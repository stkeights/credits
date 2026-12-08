// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Minimal zero-dependency JSON string escaping and field extraction helpers.

/// Escapes `s` for safe embedding inside a double-quoted JSON string literal, including all
/// ASCII control characters `0x00..=0x1f`.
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

/// Extracts a string value for `"key"` from a JSON object, decoding `\n`, `\r`, `\t`, and escaped characters.
pub fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        let rest = json[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_part = after_colon.trim_start();
            if let Some(after_quote) = val_part.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = after_quote.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => out.push('\n'),
                                'r' => out.push('\r'),
                                't' => out.push('\t'),
                                other => out.push(other),
                            }
                        }
                    } else if c == '"' {
                        return Some(out);
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        search_from = after_key;
    }
    None
}

/// Extracts a whole-number field, written as a JSON number or as a string of digits.
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let after_key = search_from + rel + needle.len();
        if let Some(after_colon) = json[after_key..].trim_start().strip_prefix(':') {
            let val = after_colon.trim_start();
            let val = val.strip_prefix('"').unwrap_or(val);
            let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return digits.parse().ok();
            }
        }
        search_from = after_key;
    }
    None
}

/// Extracts a JSON-RPC `"id"` field as a raw JSON scalar (`"str"`, integer, or `null`).
pub fn extract_json_id(json: &str) -> Option<String> {
    let needle = "\"id\"";
    let idx = json.find(needle)?;
    let rest = json[idx + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if rest.starts_with('"') {
        let parsed = extract_json_str(json, "id")?;
        return Some(format!("\"{}\"", json_escape(&parsed)));
    }
    let end = rest
        .find([',', '}', ']', ' ', '\t', '\r', '\n'])
        .unwrap_or(rest.len());
    let token = &rest[..end];
    if token == "null" || token.parse::<i64>().is_ok() || token.parse::<u64>().is_ok() {
        Some(token.to_owned())
    } else {
        Some("null".to_owned())
    }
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
}
