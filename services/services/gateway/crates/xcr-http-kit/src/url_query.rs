// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! URL query string lookup and percent-decoding helpers.

/// Looks up `key` in a `&`-separated query string and returns its raw (undecoded) slice.
///
/// # Examples
///
/// ```
/// use xcr_http_kit::query_param;
///
/// assert_eq!(query_param("inv=ORD%2D42&amount=5.00", "inv"), Some("ORD%2D42"));
/// assert_eq!(query_param("inv=ORD%2D42", "missing"), None);
/// ```
pub fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

/// Percent-decodes an application/x-www-form-urlencoded or query component (`+` -> space).
///
/// # Examples
///
/// ```
/// use xcr_http_kit::percent_decode;
///
/// assert_eq!(percent_decode("ORD%2D42+coffee%21"), "ORD-42 coffee!");
/// ```
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        } else if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_param_and_percent_decode_roundtrip() {
        assert_eq!(
            query_param("a=1&inv=ORD%2D42+ok&b=2", "inv"),
            Some("ORD%2D42+ok")
        );
        assert_eq!(query_param("a=1&b=2", "missing"), None);
        assert_eq!(percent_decode("ORD%2D42+ok%21"), "ORD-42 ok!");
        assert_eq!(percent_decode("trailing%2"), "trailing%2");
    }
}
