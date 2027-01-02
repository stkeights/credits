// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Minimal zero-dependency JSON string escaping and field extraction helpers.

/// Escapes `s` for safe embedding inside a double-quoted JSON string literal, including all
/// ASCII control characters `0x00..=0x1f`.
///
/// # Examples
///
/// ```
/// use xcr_http_kit::json_escape;
///
/// assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
/// ```
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

/// Maximum nesting depth accepted by [`is_valid_json`].
const MAX_JSON_DEPTH: usize = 64;

fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_json_delim(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len() || is_json_ws(bytes[pos]) || matches!(bytes[pos], b',' | b'}' | b']')
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_json_ws(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn decode_hex4(bytes: &[u8], pos: usize) -> Option<u16> {
    if pos + 4 > bytes.len() {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[pos..pos + 4] {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return None,
        };
        val = (val << 4) | d;
    }
    Some(val)
}

/// Parses an RFC 8259 JSON string literal starting at `pos` (which must point to `b'"'`),
/// returning the unescaped `String` and the byte index immediately after the closing `b'"'`.
fn parse_json_string(input: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let mut i = pos + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b < 0x20 {
            return None;
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'/' => {
                    out.push('/');
                    i += 1;
                }
                b'b' => {
                    out.push('\x08');
                    i += 1;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'u' => {
                    let u1 = decode_hex4(bytes, i + 1)?;
                    i += 5;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                            return None;
                        }
                        let u2 = decode_hex4(bytes, i + 2)?;
                        if !(0xDC00..=0xDFFF).contains(&u2) {
                            return None;
                        }
                        i += 6;
                        let cp =
                            0x10000 + (((u32::from(u1) - 0xD800) << 10) | (u32::from(u2) - 0xDC00));
                        out.push(char::from_u32(cp)?);
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        return None;
                    } else {
                        out.push(char::from_u32(u32::from(u1))?);
                    }
                }
                _ => return None,
            }
        } else {
            let ch = input[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn parse_json_number_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match *bytes.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    Some(i)
}

fn validate_json_value(input: &str, pos: usize, depth: usize) -> Option<usize> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    let bytes = input.as_bytes();
    let i = skip_ws(bytes, pos);
    match *bytes.get(i)? {
        b'"' => {
            let (_, end) = parse_json_string(input, i)?;
            Some(end)
        }
        b'{' => {
            let mut cur = skip_ws(bytes, i + 1);
            if bytes.get(cur) == Some(&b'}') {
                return Some(cur + 1);
            }
            loop {
                let (_, after_key) = parse_json_string(input, cur)?;
                cur = skip_ws(bytes, after_key);
                if bytes.get(cur) != Some(&b':') {
                    return None;
                }
                cur = validate_json_value(input, cur + 1, depth + 1)?;
                cur = skip_ws(bytes, cur);
                match *bytes.get(cur)? {
                    b',' => cur = skip_ws(bytes, cur + 1),
                    b'}' => return Some(cur + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut cur = skip_ws(bytes, i + 1);
            if bytes.get(cur) == Some(&b']') {
                return Some(cur + 1);
            }
            loop {
                cur = validate_json_value(input, cur, depth + 1)?;
                cur = skip_ws(bytes, cur);
                match *bytes.get(cur)? {
                    b',' => cur = skip_ws(bytes, cur + 1),
                    b']' => return Some(cur + 1),
                    _ => return None,
                }
            }
        }
        b't' => bytes.get(i..i + 4).filter(|s| *s == b"true").map(|_| i + 4),
        b'f' => bytes
            .get(i..i + 5)
            .filter(|s| *s == b"false")
            .map(|_| i + 5),
        b'n' => bytes.get(i..i + 4).filter(|s| *s == b"null").map(|_| i + 4),
        b'-' | b'0'..=b'9' => parse_json_number_end(bytes, i),
        _ => None,
    }
}

/// Returns `true` iff `input` is a strictly valid RFC 8259 JSON value with no trailing garbage.
pub fn is_valid_json(input: &str) -> bool {
    let Some(end) = validate_json_value(input, 0, 0) else {
        return false;
    };
    skip_ws(input.as_bytes(), end) == input.len()
}

/// Returns `true` iff `input` is a strictly valid RFC 8259 JSON object (`{...}`) with no trailing garbage.
pub fn is_valid_json_object(input: &str) -> bool {
    let bytes = input.as_bytes();
    let start = skip_ws(bytes, 0);
    if bytes.get(start) != Some(&b'{') {
        return false;
    }
    let Some(end) = validate_json_value(input, start, 0) else {
        return false;
    };
    skip_ws(bytes, end) == input.len()
}

/// Scans `json` token-by-token (jumping over string literals so keys embedded inside string
/// values are never matched) and invokes `f(val_pos, depth)` for each member matching `key`.
fn scan_json_key<T>(
    json: &str,
    key: &str,
    mut f: impl FnMut(usize, usize) -> Option<T>,
) -> Option<T> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let (parsed, after_str) = parse_json_string(json, i)?;
                let after_ws = skip_ws(bytes, after_str);
                if bytes.get(after_ws) == Some(&b':') {
                    let val_pos = skip_ws(bytes, after_ws + 1);
                    if parsed == key
                        && let Some(res) = f(val_pos, depth)
                    {
                        return Some(res);
                    }
                    i = val_pos;
                } else {
                    i = after_str;
                }
            }
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn is_valid_json_integer_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    match digits {
        [] => false,
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Extracts a string value for `"key"` from a JSON object, strictly decoding RFC 8259 escapes
/// (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` including surrogate pairs) and
/// rejecting unescaped control characters, invalid escapes, or trailing garbage.
pub fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let bytes = json.as_bytes();
    scan_json_key(json, key, |val_pos, _| {
        if bytes.get(val_pos) != Some(&b'"') {
            return None;
        }
        let (out, after) = parse_json_string(json, val_pos)?;
        is_json_delim(bytes, after).then_some(out)
    })
}

/// Extracts a whole-number field, written as a strict RFC 8259 unsigned integer or as a quoted
/// string of ASCII digits. Rejects trailing garbage, signs, floats, and invalid escapes.
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let bytes = json.as_bytes();
    scan_json_key(json, key, |val_pos, _| {
        if bytes.get(val_pos) == Some(&b'"') {
            let (s, after) = parse_json_string(json, val_pos)?;
            if !is_json_delim(bytes, after)
                || s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            return s.parse::<u64>().ok();
        }
        let mut end = val_pos;
        while end < bytes.len() && !is_json_delim(bytes, end) {
            end += 1;
        }
        let token = &json[val_pos..end];
        if token.starts_with('-') || !is_valid_json_integer_token(token) {
            return None;
        }
        token.parse::<u64>().ok()
    })
}

/// Extracts an unsigned 128-bit integer (either bare JSON number or decimal string) for `key`.
pub fn extract_json_u128(json: &str, key: &str) -> Option<u128> {
    let bytes = json.as_bytes();
    scan_json_key(json, key, |val_pos, _| {
        if bytes.get(val_pos) == Some(&b'"') {
            let (s, after) = parse_json_string(json, val_pos)?;
            if !is_json_delim(bytes, after)
                || s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            return s.parse::<u128>().ok();
        }
        let mut end = val_pos;
        while end < bytes.len() && !is_json_delim(bytes, end) {
            end += 1;
        }
        let token = &json[val_pos..end];
        if token.starts_with('-') || !is_valid_json_integer_token(token) {
            return None;
        }
        token.parse::<u128>().ok()
    })
}

/// Extracts a top-level JSON-RPC `"id"` field as a strictly valid raw JSON scalar (`"str"`,
/// RFC 8259 integer, or `null`). Malformed `"id"` values collapse to `Some("null")`.
pub fn extract_json_id(json: &str) -> Option<String> {
    let bytes = json.as_bytes();
    scan_json_key(json, "id", |val_pos, depth| {
        if depth != 1 {
            return None;
        }
        if bytes.get(val_pos) == Some(&b'"') {
            return match parse_json_string(json, val_pos) {
                Some((parsed, after)) if is_json_delim(bytes, after) => {
                    Some(format!("\"{}\"", json_escape(&parsed)))
                }
                _ => Some("null".to_owned()),
            };
        }
        let mut end = val_pos;
        while end < bytes.len() && !is_json_delim(bytes, end) {
            end += 1;
        }
        let token = &json[val_pos..end];
        if token == "null" {
            Some("null".to_owned())
        } else if is_valid_json_integer_token(token)
            && (token.parse::<i64>().is_ok() || token.parse::<u64>().is_ok())
        {
            Some(token.to_owned())
        } else {
            Some("null".to_owned())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_and_extractors_handle_ctrl_chars_and_scalars() {
        assert_eq!(
            json_escape("a\x00b\tc\x1f\"\\"),
            "a\\u0000b\\tc\\u001f\\\"\\\\"
        );
        let raw = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"units_received":12,"str_n":"99","name":"a\"b"}}"#;
        assert_eq!(extract_json_id(raw).as_deref(), Some("42"));
        assert_eq!(
            extract_json_str(raw, "method").as_deref(),
            Some("tools/call")
        );
        assert_eq!(extract_json_str(raw, "name").as_deref(), Some("a\"b"));
        assert_eq!(extract_json_u64(raw, "units_received"), Some(12));
        assert_eq!(extract_json_u64(raw, "str_n"), Some(99));
    }

    #[test]
    fn strict_json_validation_and_id_extraction_reject_injection_and_garbage() {
        // Malformed IDs must never be interpolated raw into JSON responses.
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":---,"method":"x"}"#).as_deref(),
            Some("null")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":1-2,"method":"x"}"#).as_deref(),
            Some("null")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":01,"method":"x"}"#).as_deref(),
            Some("null")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":+5,"method":"x"}"#).as_deref(),
            Some("null")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":null,"method":"x"}"#).as_deref(),
            Some("null")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":-7,"method":"x"}"#).as_deref(),
            Some("-7")
        );
        assert_eq!(
            extract_json_id(r#"{"jsonrpc":"2.0","id":"a\"b","method":"x"}"#).as_deref(),
            Some(r#""a\"b""#)
        );
        // Embedded key inside string value must not spoof field extraction.
        let spoofed = r#"{"note":"\"method\":\"evil\"","method":"good","n":123abc,"m":"45x"}"#;
        assert_eq!(extract_json_str(spoofed, "method").as_deref(), Some("good"));
        assert_eq!(extract_json_u64(spoofed, "n"), None);
        assert_eq!(extract_json_u64(spoofed, "m"), None);

        // Unicode escapes & surrogate pairs.
        assert_eq!(
            extract_json_str(r#"{"s":"\u0041\uD83D\uDE00"}"#, "s").as_deref(),
            Some("A\u{1F600}")
        );
        // Lone surrogate or invalid escape rejected.
        assert_eq!(extract_json_str(r#"{"s":"\uD800"}"#, "s"), None);
        assert_eq!(extract_json_str(r#"{"s":"\q"}"#, "s"), None);

        // RFC 8259 validator.
        assert!(is_valid_json_object(
            r#"{"a":[1,true,false,null,-0.5e+2],"b":"ok"}"#
        ));
        assert!(!is_valid_json_object(r#"{"a":1} trailing"#));
        assert!(!is_valid_json_object(r#"{"a":01}"#));
        assert!(!is_valid_json_object(r#"{"a":1,}"#));
        assert!(!is_valid_json_object(r#"{"a":"unterminated}"#));
        assert!(!is_valid_json_object(r#"[1,2,3]"#));
    }
}
