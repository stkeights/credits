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
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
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

//! **Minimal plain-HTTP/1.1 client and flat JSON field helpers** used by wallets on local networks.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Largest HTTP response a wallet reads.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;

/// Makes one plain-HTTP request and returns `(status, body)`. Only `http://` URLs: this crate has
/// no TLS, so an `https://` link is refused with an error saying so rather than sent in the clear.
pub fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    http_request_limited(method, url, body, timeout, MAX_HTTP_RESPONSE_BYTES)
}

/// [`http_request`] with a larger reply limit, for documents such as a proof-of-reserves report.
pub fn http_request_limited(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<(u16, String)> {
    let url = url.trim();
    if url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this wallet can't open https:// links yet; ask for an http:// link on your own network, or a code to paste",
        ));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP method",
        ));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an http:// link"))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty()
        || host_port.contains(['@', ' ', '\r', '\n'])
        || host_port.bytes().any(|b| b.is_ascii_control())
        || path.contains([' ', '\r', '\n'])
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed link",
        ));
    }
    let (host_only, port) = crate::handles::split_handle_authority(host_port)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "malformed link host"))?;
    let port = port.unwrap_or(80);
    let addr_spec = if host_only.contains(':') {
        format!("[{host_only}]:{port}")
    } else {
        format!("{host_only}:{port}")
    };
    let literal_loopback = host_only.eq_ignore_ascii_case("localhost")
        || host_only == "127.0.0.1"
        || host_only == "::1";
    let addrs: Vec<SocketAddr> = addr_spec.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "couldn't find that host",
        ));
    }
    for sa in &addrs {
        validate_http_target_ip(sa.ip(), literal_loopback)?;
    }
    let sock = addrs[0];
    let mut stream = TcpStream::connect_timeout(&sock, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream.take(max_bytes as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply too large",
        ));
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP reply"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status"))?;
    let chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .replace(' ', "")
            .starts_with("transfer-encoding:chunked")
    });
    let body = if chunked {
        dechunk(body).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad chunks"))?
    } else {
        body.to_owned()
    };
    Ok((status, body))
}

/// Enforces SSRF IP filtering for [`http_request_limited`].
///
/// Literal loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) may connect only to loopback IPs.
/// Non-loopback targets are refused if they resolve to loopback, private RFC1918/ULA, link-local
/// (including cloud metadata `169.254.169.254`), CGNAT, unspecified, broadcast, or multicast IPs.
fn validate_http_target_ip(ip: IpAddr, literal_loopback: bool) -> io::Result<()> {
    let canonical = ip.to_canonical();
    if literal_loopback {
        if canonical.is_loopback() {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "loopback hostname resolved to a non-loopback address",
        ));
    }
    if is_blocked_ssrf_ip(canonical) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused connection to private, loopback, link-local, or non-routable IP address",
        ));
    }
    Ok(())
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` body chunks.
pub fn dechunk(mut s: &str) -> Option<String> {
    let mut out = String::new();
    loop {
        let (size_line, rest) = s.split_once("\r\n")?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.push_str(rest.get(..size)?);
        s = rest.get(size..)?.strip_prefix("\r\n")?;
    }
}

/// Reads a JSON string starting at the opening quote; returns it and the byte after the quote.
fn json_string_at(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = s[start + 1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, start + 1 + i + 1)),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' | 'f' => {}
                'u' => {
                    let hex: String = (0..4).filter_map(|_| chars.next().map(|x| x.1)).collect();
                    let cp = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

/// Every `"key": "value"` string pair in `json`, in order, at any depth. Enough for the flat
/// replies wallets read (pay buttons, covered-fee answers); not a general JSON parser.
pub fn json_string_pairs(json: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let b = json.as_bytes();
    while i < b.len() {
        if b[i] == b'"' {
            let Some((key, after)) = json_string_at(json, i) else {
                break;
            };
            let mut j = after;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if b.get(j) == Some(&b':') {
                j += 1;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    let Some((val, end)) = json_string_at(json, j) else {
                        break;
                    };
                    out.push((key, val));
                    i = end;
                    continue;
                }
            }
            i = after;
        } else {
            i += 1;
        }
    }
    out
}

/// The first string value under `key`.
pub fn json_string_field(json: &str, key: &str) -> Option<String> {
    json_string_pairs(json)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// The boolean under `key` (`"key": true`).
pub fn json_bool_field(json: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let at = json.find(&pat)? + pat.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Escapes text for a JSON string.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_reading_handles_escapes_and_nesting() {
        let j = r#"{"accepted":true,"message":"settled \"4.95\" é","links":{"actions":[{"label":"Pay","href":"xcr:a?b=c"}]}}"#;
        assert_eq!(json_bool_field(j, "accepted"), Some(true));
        assert_eq!(
            json_string_field(j, "message").as_deref(),
            Some("settled \"4.95\" é")
        );
        let pairs = json_string_pairs(j);
        assert!(pairs.contains(&("href".into(), "xcr:a?b=c".into())));
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        assert_eq!(
            dechunk("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").as_deref(),
            Some("Wikipedia")
        );
    }

    #[test]
    fn https_is_refused_not_sent_in_the_clear() {
        let e = http_request(
            "GET",
            "https://shop.example/x",
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn ssrf_filter_blocks_private_link_local_and_loopback_for_non_loopback_targets() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        for blocked in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("fc00::1".parse().unwrap()),
        ] {
            assert_eq!(
                validate_http_target_ip(blocked, false).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "expected SSRF filter to reject {blocked}"
            );
        }
        assert!(validate_http_target_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), true).is_ok());
        assert!(
            validate_http_target_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), false).is_ok()
        );

        // Direct HTTP requests to metadata / RFC1918 IPs fail immediately with PermissionDenied.
        let err = http_request(
            "GET",
            "http://169.254.169.254/latest/meta-data/",
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let err = http_request(
            "GET",
            "http://10.0.0.1:8080/internal",
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
