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
use std::time::{Duration, Instant};

/// Largest HTTP response body a wallet reads.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;

/// Largest HTTP response header block accepted before `\r\n\r\n` (`16 KiB`), bounding header-flood
/// and Slow-Loris attacks.
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum nesting depth permitted by the strict JSON parser.
const MAX_JSON_DEPTH: usize = 32;

fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request exceeded total wall-clock deadline",
        ))
    } else {
        Ok(deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1)))
    }
}

/// Reads an HTTP/1.1 response from `stream` enforcing a strict total wall-clock `deadline`,
/// per-read remaining timeout, header size cap ([`MAX_HTTP_HEADER_BYTES`]), and body size cap
/// (`max_body_bytes`). Defeats Slow-Loris trickle attacks that drip bytes inside per-read timeouts.
pub(crate) fn read_http_response_bounded(
    stream: &mut TcpStream,
    deadline: Instant,
    max_body_bytes: usize,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let total_cap = max_body_bytes.saturating_add(MAX_HTTP_HEADER_BYTES + 4);
    let mut raw = Vec::new();
    let mut header_end: Option<usize> = None;
    let mut buf = [0u8; 4096];

    loop {
        let rem = remaining_until(deadline)?;
        stream.set_read_timeout(Some(rem))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > total_cap {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reply too large",
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        if pos > MAX_HTTP_HEADER_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "HTTP response headers too large",
                            ));
                        }
                        header_end = Some(pos);
                    } else if raw.len() > MAX_HTTP_HEADER_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP response headers too large",
                        ));
                    }
                }
                if let Some(pos) = header_end
                    && raw.len().saturating_sub(pos + 4) > max_body_bytes
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reply too large",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP request exceeded total wall-clock deadline",
                ));
            }
            Err(e) => return Err(e),
        }
    }

    let pos = header_end
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP reply"))?;
    let head = raw[..pos].to_vec();
    let body = raw[pos + 4..].to_vec();
    if body.len() > max_body_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply too large",
        ));
    }
    Ok((head, body))
}

/// Returns `true` iff `host` is a literal loopback authority (`localhost`, `127.0.0.1`, or `::1`).
pub(crate) fn is_literal_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Rejects cleartext `http://` URLs targeting non-loopback hosts, allowing only `https://` for
/// remote hosts and `http://` for literal loopback (`localhost`, `127.0.0.1`, `[::1]`).
pub fn require_https_for_non_loopback(url: &str) -> io::Result<()> {
    let url = url.trim();
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL must use https:// (or http:// on loopback only)",
        ));
    };
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty()
        || host_port.contains(['@', ' ', '\r', '\n'])
        || host_port.bytes().any(|b| b.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed URL authority",
        ));
    }
    let (host_only, _) = crate::handles::split_handle_authority(host_port)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "malformed URL host"))?;
    if is_https || is_literal_loopback_host(host_only) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cleartext http:// is forbidden for non-loopback hosts; use https://",
        ))
    }
}

/// Resolves `addr_spec` (`host:port`) with a bounded `timeout` so a stalled OS DNS resolver
/// cannot hang the caller indefinitely. Literal IP:port specs are parsed directly without spawning.
pub fn resolve_socket_addrs_timeout(
    addr_spec: &str,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(sa) = addr_spec.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let spec = addr_spec.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(String::from("xcr-dns-resolve"))
        .spawn(move || {
            let res = spec.to_socket_addrs().map(|it| it.collect::<Vec<_>>());
            let _ = tx.send(res);
        })
        .map_err(|e| io::Error::other(format!("DNS resolver thread failed: {e}")))?;
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS resolution timed out",
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "DNS resolver thread terminated unexpectedly",
        )),
    }
}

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
    let deadline = Instant::now() + timeout;
    let literal_loopback = is_literal_loopback_host(host_only);
    let addrs = resolve_socket_addrs_timeout(&addr_spec, remaining_until(deadline)?)?;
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
    let mut stream = TcpStream::connect_timeout(&sock, remaining_until(deadline)?)?;
    stream.set_write_timeout(Some(remaining_until(deadline)?))?;
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let (head_bytes, body_bytes) = read_http_response_bounded(&mut stream, deadline, max_bytes)?;
    let head = std::str::from_utf8(&head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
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
    let decoded_body = if chunked {
        dechunk_bytes(&body_bytes, max_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad chunks"))?
    } else {
        body_bytes
    };
    let body = String::from_utf8_lossy(&decoded_body).into_owned();
    Ok((status, body))
}

/// Rejects private, loopback, link-local, metadata, NAT64, 6to4, Teredo, deprecated site-local,
/// documentation, multicast, and other non-routable IPv4/IPv6 addresses (SSRF protection).
pub fn reject_private_ip(ip: IpAddr) -> io::Result<()> {
    if is_blocked_ssrf_ip(ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused connection to private, loopback, link-local, or non-routable IP address",
        ));
    }
    Ok(())
}

/// Enforces SSRF IP filtering for [`http_request_limited`].
///
/// Literal loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) may connect only to loopback IPs.
/// Non-loopback targets are refused if they resolve to loopback, private RFC1918/ULA, link-local
/// (including cloud metadata `169.254.169.254`), CGNAT, NAT64, 6to4, Teredo, deprecated
/// site-local, documentation, unspecified, broadcast, or multicast IPs.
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
    reject_private_ip(canonical)
}

pub(crate) fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let is_nat64_well_known = s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0;
            let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
            let is_6to4 = s[0] == 0x2002;
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
            let is_benchmarking = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000;
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
            let is_v4_compatible =
                s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
            let is_v4_translated =
                s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || is_site_local
                || is_nat64_well_known
                || is_nat64_local
                || is_6to4
                || is_teredo
                || is_documentation
                || is_benchmarking
                || is_discard
                || is_v4_compatible
                || is_v4_translated
        }
    }
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` raw bytes while strictly capping output length.
fn dechunk_bytes(mut raw: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = raw.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[..crlf]).ok()?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        raw = &raw[crlf + 2..];
        if size == 0 {
            return Some(out);
        }
        if out.len().checked_add(size)? > max_bytes || raw.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&raw[..size]);
        if &raw[size..size + 2] != b"\r\n" {
            return None;
        }
        raw = &raw[size + 2..];
    }
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` body chunks.
pub fn dechunk(s: &str) -> Option<String> {
    let bytes = dechunk_bytes(s.as_bytes(), s.len())?;
    String::from_utf8(bytes).ok()
}

/// Lightweight strict RFC 8259 JSON AST used by `xcr-sdk` parsers (zero external crates).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Returns the unique top-level object member named `key` (returning `None` if absent or
    /// duplicated, preventing duplicate-key smuggling).
    pub(crate) fn object_field(&self, key: &str) -> Option<&JsonValue> {
        let Self::Object(entries) = self else {
            return None;
        };
        let mut found = None;
        for (k, v) in entries {
            if k == key {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
        found
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

struct JsonScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self
                .consume_literal(b"true")
                .map(|()| JsonValue::Bool(true)),
            b'f' => self
                .consume_literal(b"false")
                .map(|()| JsonValue::Bool(false)),
            b'n' => self.consume_literal(b"null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let hex = self.src.get(self.pos..self.pos + 4)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.pos += 4;
        u16::from_str_radix(hex, 16).ok()
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u1 = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&u1) {
                                // High surrogate: require a following `\uXXXX` low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.pos += 2;
                                let u2 = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&u2) {
                                    return None;
                                }
                                let cp = 0x10000
                                    + ((u32::from(u1) - 0xD800) << 10)
                                    + (u32::from(u2) - 0xDC00);
                                out.push(char::from_u32(cp)?);
                            } else if (0xDC00..=0xDFFF).contains(&u1) {
                                return None;
                            } else {
                                out.push(char::from_u32(u32::from(u1))?);
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {
                    let ch = self.src[self.pos..].chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Some(self.src[start..self.pos].to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Some(JsonValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Some(JsonValue::Object(entries));
                }
                _ => return None,
            }
        }
    }
}

/// Strictly parses a complete RFC 8259 JSON document (rejecting malformed syntax, unescaped
/// controls, excessive nesting depth, or trailing garbage).
pub(crate) fn parse_json(json: &str) -> Option<JsonValue> {
    let mut scanner = JsonScanner::new(json);
    let val = scanner.parse_value(0)?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return None;
    }
    Some(val)
}

fn collect_string_pairs(val: &JsonValue, out: &mut Vec<(String, String)>) {
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                match v {
                    JsonValue::String(s) => out.push((k.clone(), s.clone())),
                    JsonValue::Object(_) | JsonValue::Array(_) => collect_string_pairs(v, out),
                    _ => {}
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_string_pairs(item, out);
            }
        }
        _ => {}
    }
}

/// Every `"key": "value"` string pair in a strictly valid JSON document, in document order.
pub fn json_string_pairs(json: &str) -> Vec<(String, String)> {
    let Some(root) = parse_json(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_string_pairs(&root, &mut out);
    out
}

/// Top-level string value under `key` in a strictly valid JSON object.
///
/// Never matches text inside string values, nested objects, malformed JSON, or duplicate keys.
pub fn json_string_field(json: &str, key: &str) -> Option<String> {
    let root = parse_json(json)?;
    match root.object_field(key)? {
        JsonValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Top-level boolean value under `key` (`"key": true` or `"key": false`) in a strictly valid JSON
/// object.
///
/// Never matches text inside string values (e.g. `"error": "failed \"accepted\": true"`), nested
/// objects, non-boolean strings, malformed JSON, or duplicate keys.
pub fn json_bool_field(json: &str, key: &str) -> Option<bool> {
    let root = parse_json(json)?;
    match root.object_field(key)? {
        JsonValue::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Top-level unsigned 64-bit integer value under `key` in a strictly valid JSON object.
///
/// Never matches text inside string values, nested objects, signed/fractional numbers, or
/// duplicate keys.
pub fn json_u64_field(json: &str, key: &str) -> Option<u64> {
    let root = parse_json(json)?;
    match root.object_field(key)? {
        JsonValue::Number(n) if n.bytes().all(|b| b.is_ascii_digit()) => n.parse::<u64>().ok(),
        _ => None,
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

    #[test]
    fn json_field_parsers_resist_string_escape_nesting_and_duplicate_spoofing() {
        // Escaped `"accepted": true` inside an error string must NEVER spoof `accepted: true`.
        let spoofed_err = r#"{"error":"failed \"accepted\": true","accepted":false}"#;
        assert_eq!(json_bool_field(spoofed_err, "accepted"), Some(false));

        let spoofed_only_str = r#"{"error":"failed \"accepted\": true","count":"42"}"#;
        assert_eq!(json_bool_field(spoofed_only_str, "accepted"), None);
        assert_eq!(json_u64_field(spoofed_only_str, "count"), None);

        // Nested objects must not spoof top-level security fields.
        let nested_spoof = r#"{"meta":{"accepted":true,"stealth_uri":"evil","height":99},"accepted":false,"height":7}"#;
        assert_eq!(json_bool_field(nested_spoof, "accepted"), Some(false));
        assert_eq!(json_string_field(nested_spoof, "stealth_uri"), None);
        assert_eq!(json_u64_field(nested_spoof, "height"), Some(7));

        // Non-boolean prefix (`trueish`) and duplicate keys must be rejected.
        assert_eq!(json_bool_field(r#"{"accepted":trueish}"#, "accepted"), None);
        assert_eq!(
            json_bool_field(r#"{"accepted":true,"accepted":false}"#, "accepted"),
            None
        );
        assert_eq!(json_string_field(r#"{"k":"a","k":"b"}"#, "k"), None);

        // Excessive nesting depth is refused cleanly without stack overflow.
        let deep = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json(&deep).is_none());

        // Surrogate pair decoding and u64 parsing work cleanly on valid objects.
        let valid = r#"{"ok":true,"n":12345,"neg":-1,"flt":1.5,"emoji":"\uD83D\uDE00"}"#;
        assert_eq!(json_bool_field(valid, "ok"), Some(true));
        assert_eq!(json_u64_field(valid, "n"), Some(12345));
        assert_eq!(json_u64_field(valid, "neg"), None);
        assert_eq!(json_u64_field(valid, "flt"), None);
        assert_eq!(json_string_field(valid, "emoji").as_deref(), Some("😀"));
    }

    #[test]
    fn ssrf_filter_blocks_ipv6_nat64_6to4_teredo_sitelocal_doc_multicast_and_v4_mapped() {
        for addr_str in [
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
        ] {
            let ip: IpAddr = addr_str.parse().unwrap();
            assert_eq!(
                reject_private_ip(ip).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "expected SSRF filter to reject {addr_str}"
            );
        }
        // Public routable IPv6 (outside special-purpose/doc/transition ranges) is permitted.
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert!(reject_private_ip(public_v6).is_ok());
    }

    #[test]
    fn require_https_for_non_loopback_enforces_tls_remotely() {
        assert!(
            require_https_for_non_loopback("https://pay.example.com/.well-known/xcr-pay.json")
                .is_ok()
        );
        assert!(require_https_for_non_loopback("http://127.0.0.1:8080/api").is_ok());
        assert!(require_https_for_non_loopback("http://localhost:8080/api").is_ok());
        assert!(require_https_for_non_loopback("http://[::1]:8080/api").is_ok());

        for bad in [
            "http://pay.example.com/api",
            "http://127.0.0.1.nip.io/api",
            "http://10.0.0.1:8080/api",
        ] {
            assert_eq!(
                require_https_for_non_loopback(bad).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{bad}"
            );
        }
        assert_eq!(
            require_https_for_non_loopback("file:///etc/passwd")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn slow_loris_trickle_and_oversized_headers_are_terminated_by_wall_clock_and_size_caps() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        // 1. Slow-Loris trickle server: drips 1 byte every 25ms (well below the 150ms socket
        //    read timeout, so an unhardened per-read timeout client would hang indefinitely).
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let slow_srv = thread::spawn(move || {
            if let Ok((mut sock, _)) = slow_listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n");
                for _ in 0..40 {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    if sock.write_all(b"X-Slow: a\r\n").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });
        let started = Instant::now();
        let err = http_request(
            "GET",
            &format!("http://127.0.0.1:{slow_port}/slow"),
            None,
            Duration::from_millis(150),
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = slow_srv.join();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "unexpected err: {err}");
        assert!(
            elapsed < Duration::from_millis(800),
            "Slow-Loris client must terminate at wall-clock deadline, took {elapsed:?}"
        );

        // 2. Oversized HTTP header flood (> MAX_HTTP_HEADER_BYTES without `\r\n\r\n`) fails closed.
        let flood_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let flood_port = flood_listener.local_addr().unwrap().port();
        let flood_srv = thread::spawn(move || {
            if let Ok((mut sock, _)) = flood_listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nX-Pad: ");
                let pad = vec![b'A'; MAX_HTTP_HEADER_BYTES + 1024];
                let _ = sock.write_all(&pad);
            }
        });
        let err = http_request(
            "GET",
            &format!("http://127.0.0.1:{flood_port}/flood"),
            None,
            Duration::from_secs(2),
        )
        .unwrap_err();
        let _ = flood_srv.join();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidData,
            "oversized header flood must fail with InvalidData, got: {err}"
        );
    }
}
