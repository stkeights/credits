// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Strict HTTP/1.1 request/response framing, `Transfer-Encoding: chunked` streaming responses,
//! bounded-deadline socket reads/writes, CSRF session tokens, and streaming HTTP client helpers.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use xcr_crypto::domain_hash;

use crate::http_guard;

/// How long a client has to take a whole response (or one chunk of a streamed one).
pub const WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// The most [`write_all_within`] hands the kernel in one call.
const WRITE_PIECE: usize = 64 * 1024;

/// Writes all of `bytes` within `within`, however slowly the other side reads: the limit is on
/// the whole write, not on each part of it, so a reader that takes a byte now and then cannot
/// hold the writer for longer.
pub fn write_all_within(stream: &mut TcpStream, bytes: &[u8], within: Duration) -> io::Result<()> {
    let start = std::time::Instant::now();
    let mut written = 0;
    while written < bytes.len() {
        let left = within.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(left))?;
        let end = bytes.len().min(written + WRITE_PIECE);
        match stream.write(&bytes[written..end]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A whole HTTP/1.1 response as bytes. `extra_headers` is whole `Name: value\r\n` lines.
pub fn http_response_bytes(
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + extra_headers.len() + 128);
    let _ = write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    out.extend_from_slice(body);
    out
}

/// Writes a whole HTTP/1.1 response, giving up after [`WRITE_DEADLINE`].
pub fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let bytes = http_response_bytes(status, content_type, extra_headers, body);
    let _ = write_all_within(stream, &bytes, WRITE_DEADLINE);
}

/// A response sent piece by piece with HTTP/1.1 `Transfer-Encoding: chunked`.
///
/// [`Self::finish`] writes the terminating zero-length chunk. A response dropped without it ends
/// when the socket closes, which every HTTP client reports as a truncated body: that is how a
/// stream cut short (for example because payment stopped) differs from one that ran to its end.
pub struct ChunkedResponse {
    stream: TcpStream,
}

impl ChunkedResponse {
    /// Sends the status line and headers. `extra_headers` is whole `Name: value\r\n` lines.
    pub fn begin(
        mut stream: TcpStream,
        status: &str,
        content_type: &str,
        extra_headers: &str,
    ) -> io::Result<Self> {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        write_all_within(&mut stream, head.as_bytes(), WRITE_DEADLINE)?;
        Ok(Self { stream })
    }

    /// Sends `data` as one chunk, flushed at once. Empty data sends nothing (an empty chunk
    /// would end the response).
    pub fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(data.len() + 20);
        write!(frame, "{:x}\r\n", data.len())?;
        frame.extend_from_slice(data);
        frame.extend_from_slice(b"\r\n");
        write_all_within(&mut self.stream, &frame, WRITE_DEADLINE)
    }

    /// Ends the response cleanly.
    pub fn finish(mut self) -> io::Result<()> {
        write_all_within(&mut self.stream, b"0\r\n\r\n", WRITE_DEADLINE)
    }
}

/// True if the request line names HTTP/1.1 (the only version that can receive a chunked response).
pub fn is_http_1_1(raw_http: &str) -> bool {
    raw_http
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"))
}

/// Largest response head [`HttpResponseStream`] reads.
const MAX_RESPONSE_HEAD_BYTES: usize = 32 * 1024;
/// Largest total trailer section [`HttpResponseStream`] reads after the terminating `0` chunk.
const MAX_CHUNK_TRAILERS_BYTES: usize = 8 * 1024;

enum BodyFraming {
    /// `Transfer-Encoding: chunked`; `left` bytes remain in the current chunk.
    Chunked { left: u64, first: bool },
    /// `Content-Length`; `left` bytes remain.
    Length(u64),
    /// Neither: the body runs until the server closes the connection.
    UntilClose,
}

/// An HTTP/1.1 response read as it arrives: the head first, then the body through [`Read`],
/// whichever way the server framed it (chunked, `Content-Length`, or until close).
///
/// `read` returns `Ok(0)` only at a clean end of the body. A chunked or `Content-Length` body
/// cut short is `ErrorKind::UnexpectedEof`.
pub struct HttpResponseStream {
    reader: BufReader<TcpStream>,
    /// The status code.
    pub status: u16,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    finished: bool,
}

/// Splits `http://host[:port]/path` into `host[:port]` and `/path`.
pub fn parse_http_url(url: &str) -> io::Result<(String, String)> {
    let bad = |m: &'static str| io::Error::new(io::ErrorKind::InvalidInput, m);
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| bad("only http:// URLs are supported (this gateway has no TLS)"))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty()
        || host_port.contains(['@', ' ', '\r', '\n'])
        || path.contains([' ', '\r', '\n'])
    {
        return Err(bad("malformed http:// URL"));
    }
    Ok((host_port.to_owned(), path.to_owned()))
}

impl HttpResponseStream {
    /// Sends one request to `addr` and reads the response head. `headers` is whole
    /// `Name: value\r\n` lines; `Host`, `Content-Length` and `Connection: close` are added.
    pub fn start(
        addr: SocketAddr,
        host: &str,
        method: &str,
        target: &str,
        headers: &str,
        body: &[u8],
        timeout: Duration,
    ) -> io::Result<Self> {
        let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let _ = stream.set_nodelay(true);
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        Self::read_head(stream)
    }

    /// [`Self::start`] for an `http://host[:port]/path` URL.
    pub fn start_url(
        url: &str,
        method: &str,
        headers: &str,
        body: &[u8],
        timeout: Duration,
    ) -> io::Result<Self> {
        let (host_port, path) = parse_http_url(url)?;
        let spec = if host_port
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            host_port.clone()
        } else {
            format!("{host_port}:80")
        };
        let addr = spec
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host lookup failed"))?;
        Self::start(addr, &host_port, method, &path, headers, body, timeout)
    }

    fn read_head(stream: TcpStream) -> io::Result<Self> {
        let bad = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
        let mut reader = BufReader::with_capacity(16 * 1024, stream);
        let mut total = 0usize;
        let mut read_line = |reader: &mut BufReader<TcpStream>| -> io::Result<String> {
            let mut line = Vec::new();
            let n = reader
                .by_ref()
                .take((MAX_RESPONSE_HEAD_BYTES - total) as u64 + 1)
                .read_until(b'\n', &mut line)?;
            total += n;
            if n == 0 || total > MAX_RESPONSE_HEAD_BYTES || line.last() != Some(&b'\n') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete or oversized HTTP response head",
                ));
            }
            Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
        };
        let status_line = read_line(&mut reader)?;
        let status = status_line
            .strip_prefix("HTTP/1.")
            .and_then(|r| r.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(|| bad("malformed HTTP status line"))?;
        let mut headers = Vec::new();
        loop {
            let line = read_line(&mut reader)?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let find = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        let framing = if find("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            BodyFraming::Chunked {
                left: 0,
                first: true,
            }
        } else if let Some(len) = find("content-length") {
            BodyFraming::Length(
                len.parse::<u64>()
                    .map_err(|_| bad("invalid Content-Length in response"))?,
            )
        } else {
            BodyFraming::UntilClose
        };
        Ok(Self {
            reader,
            status,
            headers,
            framing,
            finished: false,
        })
    }

    /// The value of response header `name` (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    /// True once the body has been read to its clean end.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Reads the rest of the body, refusing more than `max_bytes`.
    pub fn read_to_end_limited(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            if out.len() + n > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response body exceeds limit",
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    fn chunk_line_counted(&mut self) -> io::Result<(String, usize)> {
        let mut line = Vec::new();
        let n = self
            .reader
            .by_ref()
            .take(1024)
            .read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunked response ended without its terminating chunk",
            ));
        }
        Ok((String::from_utf8_lossy(&line).trim_end().to_owned(), n))
    }

    fn chunk_line(&mut self) -> io::Result<String> {
        self.chunk_line_counted().map(|(s, _)| s)
    }
}

impl Read for HttpResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        let cut = || io::Error::new(io::ErrorKind::UnexpectedEof, "response body cut short");
        match self.framing {
            BodyFraming::UntilClose => {
                let n = self.reader.read(buf)?;
                if n == 0 {
                    self.finished = true;
                }
                Ok(n)
            }
            BodyFraming::Length(left) => {
                if left == 0 {
                    self.finished = true;
                    return Ok(0);
                }
                let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(cut());
                }
                self.framing = BodyFraming::Length(left - n as u64);
                if left == n as u64 {
                    self.finished = true;
                }
                Ok(n)
            }
            BodyFraming::Chunked { left, first } => {
                let mut left = left;
                if left == 0 {
                    if !first {
                        let sep = self.chunk_line()?;
                        if !sep.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "malformed chunk terminator",
                            ));
                        }
                    }
                    let size_line = self.chunk_line()?;
                    let hex = size_line.split(';').next().unwrap_or("").trim();
                    left = u64::from_str_radix(hex, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "malformed chunk size")
                    })?;
                    if left == 0 {
                        let mut trailer_bytes = 0usize;
                        loop {
                            let (line, n) = self.chunk_line_counted()?;
                            trailer_bytes = trailer_bytes.saturating_add(n);
                            if trailer_bytes > MAX_CHUNK_TRAILERS_BYTES {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunked response trailers exceed 8 KiB limit",
                                ));
                            }
                            if line.is_empty() {
                                break;
                            }
                        }
                        self.finished = true;
                        return Ok(0);
                    }
                }
                let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = self.reader.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(cut());
                }
                self.framing = BodyFraming::Chunked {
                    left: left - n as u64,
                    first: false,
                };
                Ok(n)
            }
        }
    }
}

/// Makes one HTTP/1.1 request to `addr` and returns `(status, response head, body)`. `headers` is
/// whole `Name: value\r\n` lines. For local programs and tests; the body is capped at 1 MiB.
pub fn http_exchange(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<(u16, String, String)> {
    let mut resp = HttpResponseStream::start(
        addr,
        &addr.to_string(),
        method,
        target,
        headers,
        body,
        Duration::from_secs(20),
    )?;
    let raw = resp.read_to_end_limited(1024 * 1024)?;
    let head = resp
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\r\n");
    Ok((
        resp.status,
        head,
        String::from_utf8_lossy(&raw).into_owned(),
    ))
}

/// Helper for tests and local scripts to issue an HTTP/1.1 request to `addr`.
pub fn http_request(addr: SocketAddr, method: &str, target: &str) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    let req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((code, body.to_owned()))
}

/// Issues an authenticated HTTP/1.1 request carrying the gateway's `X-XCR-CSRF` session token.
pub fn http_request_with_token(
    addr: SocketAddr,
    method: &str,
    target: &str,
    csrf_token: &str,
) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nX-XCR-CSRF: {csrf_token}\r\nX-XCR-Token: {csrf_token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((code, body.to_owned()))
}

/// Generates a fresh 128-bit hex CSRF session token.
pub fn generate_csrf_token() -> String {
    let h = domain_hash("XCR.GW.CSRF_TOKEN.V1", &[&xcr_crypto::os_random_32()]);
    h.to_hex()[..32].to_owned()
}

/// Enforces both cross-site browser isolation AND mandatory `X-XCR-CSRF` / `X-XCR-Token`
/// verification on mutating wallet `POST` requests, regardless of whether `Origin` or
/// `Sec-Fetch-Site` headers are present (closing local `curl` / SSRF bypasses).
pub fn check_csrf_request_allowed(raw_http: &str, expected_token: &str) -> bool {
    if http_guard::cross_site(raw_http) {
        return false;
    }
    http_guard::has_session_token(raw_http, expected_token)
}

/// Largest request head (request line and headers) the gateway reads.
/// Sized to hold a `SLH-DSA-256s` voucher/payment header (`~60 KiB` hex) plus ordinary headers.
pub const MAX_HEAD_BYTES: usize = 96 * 1024;
/// Most header lines a request may carry, not counting the request line.
pub const MAX_HEADER_LINES: usize = 64;
/// Longest single line in the request head (the request line or one header), not counting CRLF.
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Longest `X-Credits-Stream-Voucher` or `X-XCR-Payment` header line (`HybridMlDsa87` vouchers are
/// `~14.9 KiB` hex and `SLH-DSA-256s` vouchers are `~60 KiB` hex, plus URI metadata).
pub const MAX_VOUCHER_HEADER_LINE_BYTES: usize = 80 * 1024;
/// How long a client has to finish the request head. Counted from the same instant as
/// [`REQUEST_DEADLINE`], and never allowed to run longer than that total.
pub const HEADER_DEADLINE: Duration = Duration::from_secs(5);
/// How long a client has, from the moment the connection is accepted, to send the whole
/// request. The head and the body share this one deadline.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

const SINGLE_HEADERS: [&str; 11] = [
    "host",
    "content-length",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "x-xcr-csrf",
    "x-xcr-token",
    "authorization",
    "x-xcr-payment",
    "x-credits-stream-voucher",
];

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

fn parse_content_length(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_voucher_header_line(line: &[u8]) -> bool {
    const VOUCHER_PREFIXES: [&[u8]; 2] = [b"x-credits-stream-voucher:", b"x-xcr-payment:"];
    VOUCHER_PREFIXES.iter().any(|prefix| {
        line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

fn header_line_cap(line: &[u8]) -> usize {
    if is_voucher_header_line(line) {
        MAX_VOUCHER_HEADER_LINE_BYTES
    } else {
        MAX_HEADER_LINE_BYTES
    }
}

fn header_line_limit_error(line: &[u8]) -> &'static str {
    if is_voucher_header_line(line) {
        "a voucher header line exceeds 80 KiB"
    } else {
        "a header line exceeds 8 KiB"
    }
}

/// Returns the rejection message when a line of the request head, or the unfinished line if the
/// head has not ended, is longer than its cap ([`MAX_HEADER_LINE_BYTES`], or
/// [`MAX_VOUCHER_HEADER_LINE_BYTES`] for a PQ `X-Credits-Stream-Voucher` / `X-XCR-Payment`
/// header). Bytes after the header terminator are the body.
fn header_line_exceeds_cap(raw: &[u8]) -> Option<&'static str> {
    let head = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|end| &raw[..end])
        .unwrap_or(raw);
    let mut start = 0;
    let mut i = 0;
    while i + 1 < head.len() {
        if head[i] == b'\r' && head[i + 1] == b'\n' {
            let line = &head[start..i];
            if line.len() > header_line_cap(line) {
                return Some(header_line_limit_error(line));
            }
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    let tail = &head[start..];
    (tail.len() > header_line_cap(tail)).then(|| header_line_limit_error(tail))
}

fn head_lines(head: &[u8]) -> Option<Vec<&[u8]>> {
    let mut lines = Vec::new();
    let mut rest = head;
    while let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
        lines.push(&rest[..i]);
        rest = &rest[i + 2..];
    }
    lines.push(rest);
    lines
        .iter()
        .all(|l| !l.contains(&b'\r') && !l.contains(&b'\n'))
        .then_some(lines)
}

#[derive(Debug, PartialEq, Eq)]
struct RequestHead {
    content_length: usize,
    wants_continue: bool,
}

type Rejection = (&'static str, &'static str);

fn parse_request_head(head: &[u8]) -> Result<RequestHead, Rejection> {
    const BAD: &str = "400 Bad Request";
    if head
        .iter()
        .any(|&b| !(b == b'\r' || b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b)))
    {
        return Err((
            BAD,
            "request head contains bytes that are not printable ASCII",
        ));
    }
    let Some(lines) = head_lines(head) else {
        return Err((BAD, "request lines must end in CRLF"));
    };
    if lines.len() > MAX_HEADER_LINES + 1 {
        return Err((
            "431 Request Header Fields Too Large",
            "too many header lines",
        ));
    }
    let mut seen = [false; SINGLE_HEADERS.len()];
    let mut content_length = None;
    let mut wants_continue = false;
    for (i, line) in lines.into_iter().enumerate() {
        if line.len() > header_line_cap(line) {
            return Err((
                "431 Request Header Fields Too Large",
                header_line_limit_error(line),
            ));
        }
        if i == 0 {
            let mut parts = line.split(|&b| b == b' ');
            let (Some(method), Some(target), Some(version), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err((BAD, "malformed request line"));
            };
            if method.is_empty()
                || method.len() > 16
                || !method.iter().all(u8::is_ascii_uppercase)
                || !target.starts_with(b"/")
                || target.contains(&b'\t')
                || !(version == b"HTTP/1.1" || version == b"HTTP/1.0")
            {
                return Err((BAD, "malformed request line"));
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err((BAD, "malformed header line"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_token_byte(b)) {
            return Err((BAD, "malformed header name"));
        }
        let value = trim_ows(&line[colon + 1..]);
        if let Some(idx) = SINGLE_HEADERS
            .iter()
            .position(|h| name.eq_ignore_ascii_case(h.as_bytes()))
        {
            if seen[idx] {
                return Err((BAD, "a header that must appear once appears twice"));
            }
            seen[idx] = true;
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err((
                "501 Not Implemented",
                "Transfer-Encoding is not supported; send Content-Length",
            ));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let Some(n) = parse_content_length(value) else {
                return Err((BAD, "invalid Content-Length header"));
            };
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"expect")
            && value.eq_ignore_ascii_case(b"100-continue")
        {
            wants_continue = true;
        }
    }
    Ok(RequestHead {
        content_length: content_length.unwrap_or(0),
        wants_continue,
    })
}

#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpReadOutcome {
    Empty,
    Request(String),
    Reject(&'static str, &'static str),
}

#[cfg(test)]
pub(crate) fn read_http_request(stream: &mut TcpStream, max_bytes: usize) -> HttpReadOutcome {
    read_http_request_within(stream, max_bytes, HEADER_DEADLINE, REQUEST_DEADLINE)
}

/// Reads one complete HTTP/1.1 request (the head, then the whole `Content-Length` body across
/// split TCP segments, including `Expect: 100-continue` clients) of at most `max_bytes`.
///
/// `header_within` and `request_within` are measured from the call. The head and the body share
/// `request_within`; the head may also end sooner at `header_within`. The connection thread
/// passes the accept instant to `read_http_request_since` so that clock starts when the
/// socket is accepted.
pub fn read_http_request_within(
    stream: &mut TcpStream,
    max_bytes: usize,
    header_within: Duration,
    request_within: Duration,
) -> HttpReadOutcome {
    read_http_request_since(
        stream,
        max_bytes,
        header_within,
        request_within,
        Instant::now(),
    )
}

pub(crate) enum HttpReadPartsOutcome {
    Empty,
    Request { head: String, body: Vec<u8> },
    Reject(&'static str, &'static str),
}

/// [`read_http_request_within`], with the deadline already running at `start`.
pub(crate) fn read_http_request_since(
    stream: &mut TcpStream,
    max_bytes: usize,
    header_within: Duration,
    request_within: Duration,
    start: Instant,
) -> HttpReadOutcome {
    match read_http_request_parts_since(stream, max_bytes, header_within, request_within, start) {
        HttpReadPartsOutcome::Empty => HttpReadOutcome::Empty,
        HttpReadPartsOutcome::Reject(s, w) => HttpReadOutcome::Reject(s, w),
        HttpReadPartsOutcome::Request { mut head, body } => {
            head.push_str(&String::from_utf8_lossy(&body));
            HttpReadOutcome::Request(head)
        }
    }
}

/// Reads an HTTP/1.1 request, returning the validated UTF-8 head (including `\r\n\r\n`) and the
/// exact untouched raw binary body bytes without eagerly pre-allocating `Content-Length`.
pub(crate) fn read_http_request_parts_since(
    stream: &mut TcpStream,
    max_bytes: usize,
    header_within: Duration,
    request_within: Duration,
    start: Instant,
) -> HttpReadPartsOutcome {
    let head_cap = MAX_HEAD_BYTES.min(max_bytes);
    // One budget for the whole request. A longer header allowance cannot extend it.
    let head_budget = header_within.min(request_within);
    let mut raw = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 4_096];
    let mut expected_total: Option<usize> = None;
    let mut body_start: Option<usize> = None;
    let mut timed_out = false;

    loop {
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            raw.truncate(total);
            break;
        }
        let within = if expected_total.is_none() {
            head_budget
        } else {
            request_within
        };
        let left = within.saturating_sub(start.elapsed());
        if left.is_zero() {
            timed_out = true;
            break;
        }
        let _ = stream.set_read_timeout(Some(left));
        let prev_len = raw.len();
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                timed_out = true;
                break;
            }
            Err(_) => break,
        };
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_some() {
            continue;
        }
        if let Some(reason) = header_line_exceeds_cap(&raw) {
            return HttpReadPartsOutcome::Reject("431 Request Header Fields Too Large", reason);
        }

        let scan_from = prev_len.saturating_sub(3);
        let Some(rel_end) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") else {
            if raw.len() > head_cap {
                return HttpReadPartsOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "HTTP headers exceed 96 KiB limit",
                );
            }
            continue;
        };
        let hdr_end = scan_from + rel_end;
        if hdr_end > head_cap {
            return HttpReadPartsOutcome::Reject(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed 96 KiB limit",
            );
        }
        let head = match parse_request_head(&raw[..hdr_end]) {
            Ok(head) => head,
            Err((status, why)) => return HttpReadPartsOutcome::Reject(status, why),
        };
        let target_total = (hdr_end + 4).checked_add(head.content_length);
        let Some(target_total) = target_total.filter(|&t| t <= max_bytes) else {
            return HttpReadPartsOutcome::Reject(
                "413 Payload Too Large",
                "request exceeds gateway size limit",
            );
        };
        // Grow `raw` incrementally as body bytes arrive rather than eagerly reserving
        // `target_total`, so a stalled client declaring a large Content-Length cannot trigger
        // upfront memory allocation.
        if target_total > raw.len() && head.wants_continue {
            let left = request_within.saturating_sub(start.elapsed());
            if left.is_zero() {
                timed_out = true;
                break;
            }
            let _ = stream.set_write_timeout(Some(left));
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        body_start = Some(hdr_end + 4);
        expected_total = Some(target_total);
    }

    if raw.is_empty() {
        return HttpReadPartsOutcome::Empty;
    }
    let complete = expected_total.is_some_and(|total| raw.len() >= total);
    if !complete {
        return match (timed_out, expected_total) {
            (true, _) => HttpReadPartsOutcome::Reject(
                "408 Request Timeout",
                "the request did not arrive in time",
            ),
            (false, None) => {
                HttpReadPartsOutcome::Reject("400 Bad Request", "incomplete HTTP headers")
            }
            (false, Some(_)) => {
                HttpReadPartsOutcome::Reject("400 Bad Request", "incomplete HTTP request body")
            }
        };
    }
    let split_at = body_start.unwrap_or(raw.len()).min(raw.len());
    let body = raw.split_off(split_at);
    let head = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(&e.into_bytes()).into_owned(),
    };
    HttpReadPartsOutcome::Request { head, body }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json_escape;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn fragmented_tcp_post_body_and_100_continue_are_reassembled() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            match read_http_request(&mut s, 16_384) {
                HttpReadOutcome::Request(req) => req,
                other => panic!("expected complete request, got {other:?}"),
            }
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"xcr_chainInfo"}"#;
        cli.write_all(
            format!(
                "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        cli.flush().unwrap();
        thread::sleep(std::time::Duration::from_millis(15));
        cli.write_all(body.as_bytes()).unwrap();
        cli.flush().unwrap();

        let reassembled = srv.join().unwrap();
        assert!(reassembled.ends_with(body));
    }

    #[test]
    fn rejects_chunked_smuggling_conflicting_cl_oversized_body_and_escapes_ctrl_chars() {
        assert_eq!(json_escape("a\x00b\tc\x1f"), "a\\u0000b\\tc\\u001f");

        let probe = |raw_req: &str| -> HttpReadOutcome {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                read_http_request(&mut s, 1_024)
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            cli.write_all(raw_req.as_bytes()).unwrap();
            drop(cli);
            srv.join().unwrap()
        };

        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            HttpReadOutcome::Reject("501 Not Implemented", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: abc\r\n\r\n"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 9999\r\n\r\n{}"),
            HttpReadOutcome::Reject("413 Payload Too Large", _)
        ));
        assert!(matches!(
            probe("POST /rpc HTTP/1.1\r\nContent-Length: 50\r\n\r\ntruncated"),
            HttpReadOutcome::Reject("400 Bad Request", _)
        ));
        let many = |n: usize| {
            let mut req = String::from("GET / HTTP/1.1\r\n");
            for i in 0..n {
                req.push_str(&format!("X-H{i}: v\r\n"));
            }
            req + "\r\n"
        };
        assert!(matches!(
            probe(&many(MAX_HEADER_LINES)),
            HttpReadOutcome::Request(_)
        ));
        assert!(matches!(
            probe(&many(MAX_HEADER_LINES + 1)),
            HttpReadOutcome::Reject("431 Request Header Fields Too Large", _)
        ));
        assert!(matches!(
            probe(&format!(
                "GET / HTTP/1.1\r\nX-Pad: {}\r\n",
                "a".repeat(MAX_HEAD_BYTES)
            )),
            HttpReadOutcome::Reject("431 Request Header Fields Too Large", _)
        ));
    }

    fn head(text: &str) -> Result<RequestHead, Rejection> {
        parse_request_head(text.as_bytes())
    }

    #[test]
    fn a_plain_request_head_is_read_whatever_the_case_of_its_header_names() {
        for name in [
            "Content-Length",
            "content-length",
            "CONTENT-LENGTH",
            "cOnTeNt-LeNgTh",
        ] {
            assert_eq!(
                head(&format!("POST /rpc HTTP/1.1\r\nHost: a\r\n{name}: 12")),
                Ok(RequestHead {
                    content_length: 12,
                    wants_continue: false
                }),
                "{name}"
            );
        }
        for value in [":7", ": 7", ":\t7\t", ":   7  "] {
            assert_eq!(
                head(&format!("POST /rpc HTTP/1.0\r\nContent-Length{value}"))
                    .map(|h| h.content_length),
                Ok(7),
                "{value:?}"
            );
        }
        assert_eq!(
            head("GET /api/state?x=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nEXPECT: 100-Continue"),
            Ok(RequestHead {
                content_length: 0,
                wants_continue: true
            })
        );
    }

    #[test]
    fn a_request_head_two_readers_could_understand_differently_is_refused() {
        let refused = |text: &str, status: &str| match head(text) {
            Err((s, _)) => assert_eq!(s, status, "{text:?}"),
            Ok(h) => panic!("{text:?} was accepted as {h:?}"),
        };
        for content_length in [
            "Content-Length: +5",
            "Content-Length: -5",
            "Content-Length: 5, 5",
            "Content-Length: 5 5",
            "Content-Length: 0x5",
            "Content-Length: 5.0",
            "Content-Length: ",
            "Content-Length: 5\x0c",
            "Content-Length: 99999999999999999999999999",
            "Content-Length: 5\r\nContent-Length: 5",
            "Content-Length: 5\r\ncontent-length: 6",
            "Content-Length : 5",
        ] {
            refused(
                &format!("POST /rpc HTTP/1.1\r\n{content_length}"),
                "400 Bad Request",
            );
        }
        for te in [
            "Transfer-Encoding: chunked",
            "transfer-encoding: identity",
            "TRANSFER-ENCODING: gzip, chunked",
            "Content-Length: 5\r\nTransfer-Encoding: chunked",
        ] {
            refused(
                &format!("POST /rpc HTTP/1.1\r\n{te}"),
                "501 Not Implemented",
            );
        }
        for bad in [
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nHost: evil.example",
            "GET / HTTP/1.1\r\nHost: a\r\nhOsT: a",
            "GET / HTTP/1.1\r\nOrigin: http://a\r\nOrigin: http://b",
            "GET / HTTP/1.1\r\nSec-Fetch-Site: none\r\nsec-fetch-site: cross-site",
            "POST / HTTP/1.1\r\nX-XCR-CSRF: a\r\nX-Xcr-Csrf: b",
            "POST / HTTP/1.1\r\nX-XCR-Token: a\r\nx-xcr-token: b",
            "GET / HTTP/1.1\r\nX-A: 1\r\n Transfer-Encoding: chunked",
            "GET / HTTP/1.1\r\nX-A: 1\r\n\tHost: a",
            "GET / HTTP/1.1\r\nno colon here",
            "GET / HTTP/1.1\r\n: empty",
            "GET / HTTP/1.1\r\nHost : a",
            "GET / HTTP/1.1\nHost: a",
            "GET / HTTP/1.1\r\nHost: a\nContent-Length: 5",
            "GET / HTTP/1.1\r\nHost: a\rContent-Length: 5",
            "GET / HTTP/1.1\r\nHost: a\0b",
            "GET / HTTP/1.1\r\nHost: caf\u{e9}",
            "",
            "GET /",
            "GET  / HTTP/1.1",
            "GET / HTTP/1.1 extra",
            "get / HTTP/1.1",
            "GET http://evil.example/ HTTP/1.1",
            "GET * HTTP/1.1",
            "GET / HTTP/2.0",
            "GET / HTTP/0.9",
            "GET\t/\tHTTP/1.1",
            " GET / HTTP/1.1",
        ] {
            refused(bad, "400 Bad Request");
        }
    }

    fn read_with(
        max_bytes: usize,
        header_within: Duration,
        request_within: Duration,
    ) -> (TcpStream, thread::JoinHandle<(HttpReadOutcome, Duration)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let t = std::time::Instant::now();
            let out = read_http_request_within(&mut s, max_bytes, header_within, request_within);
            (out, t.elapsed())
        });
        (TcpStream::connect(addr).unwrap(), srv)
    }

    #[test]
    fn bytes_after_the_request_are_never_read_as_another_request() {
        let ms = Duration::from_millis;
        let (mut cli, srv) = read_with(4_096, ms(2_000), ms(2_000));
        let first = "POST /api/receipt HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody";
        cli.write_all(
            format!("{first}GET /api/backup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(
            srv.join().unwrap().0,
            HttpReadOutcome::Request(first.to_owned())
        );

        let (mut cli, srv) = read_with(4_096, ms(2_000), ms(2_000));
        let first = "GET /api/qr.svg HTTP/1.1\r\nHost: a\r\n\r\n";
        cli.write_all(format!("{first}POST /api/pay HTTP/1.1\r\n\r\n").as_bytes())
            .unwrap();
        assert_eq!(
            srv.join().unwrap().0,
            HttpReadOutcome::Request(first.to_owned())
        );
    }

    #[test]
    fn a_slow_request_is_cut_off_at_its_deadline_however_its_bytes_are_spaced() {
        let ms = Duration::from_millis;

        let (cli, srv) = read_with(4_096, ms(150), ms(300));
        let (out, took) = srv.join().unwrap();
        assert_eq!(out, HttpReadOutcome::Empty);
        assert!(took < ms(1_500), "{took:?}");
        drop(cli);

        let (mut cli, srv) = read_with(4_096, ms(200), ms(5_000));
        let trickle = thread::spawn(move || {
            for b in b"GET / HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
                if cli.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(ms(20));
            }
        });
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_500), "{took:?}");
        trickle.join().unwrap();

        let (mut cli, srv) = read_with(4_096, ms(1_000), ms(250));
        cli.write_all(b"POST /rpc HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial")
            .unwrap();
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_500), "{took:?}");
        drop(cli);
    }

    #[test]
    fn a_response_nobody_reads_is_given_up_on_at_its_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cli = TcpStream::connect(addr).unwrap();
        let (mut srv, _) = listener.accept().unwrap();
        let big = vec![b'x'; 64 * 1024 * 1024];
        let t = std::time::Instant::now();
        let err = write_all_within(&mut srv, &big, Duration::from_millis(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            t.elapsed() < Duration::from_millis(2_000),
            "{:?}",
            t.elapsed()
        );
        drop(cli);

        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut srv, _) = listener.accept().unwrap();
        let reader = thread::spawn(move || {
            let mut got = Vec::new();
            cli.read_to_end(&mut got).unwrap();
            got.len()
        });
        write_all_within(&mut srv, &big[..4 * 1024 * 1024], Duration::from_secs(20)).unwrap();
        drop(srv);
        assert_eq!(reader.join().unwrap(), 4 * 1024 * 1024);
    }

    fn exchange_bytes(raw_req: &[u8]) -> HttpReadOutcome {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_http_request(&mut s, 256 * 1024)
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.write_all(raw_req).unwrap();
        drop(cli);
        srv.join().unwrap()
    }

    fn exchange(raw_req: &str) -> HttpReadOutcome {
        exchange_bytes(raw_req.as_bytes())
    }

    fn header_block(n: usize) -> String {
        let mut req = String::from("GET / HTTP/1.1\r\n");
        for i in 0..n {
            req.push_str(&format!("X-H{i}: v\r\n"));
        }
        req.push_str("\r\n");
        req
    }

    #[test]
    fn slow_or_oversized_header_is_rejected() {
        assert_eq!(HEADER_DEADLINE, Duration::from_secs(5));
        assert_eq!(REQUEST_DEADLINE, Duration::from_secs(5));

        let ms = Duration::from_millis;
        // A longer header allowance cannot outlive the single request deadline.
        let (mut cli, srv) = read_with(16 * 1024, ms(2_000), ms(200));
        cli.write_all(b"GET / HTTP/1.1\r\nHost: ").unwrap();
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_000), "{took:?}");
        drop(cli);

        let (mut cli, srv) = read_with(16 * 1024, ms(2_000), ms(200));
        cli.write_all(b"POST /rpc HTTP/1.1\r\nHost: a\r\nContent-Length: 32\r\n\r\npart")
            .unwrap();
        let (out, took) = srv.join().unwrap();
        assert!(
            matches!(out, HttpReadOutcome::Reject("408 Request Timeout", _)),
            "{out:?}"
        );
        assert!(took < ms(1_000), "{took:?}");
        drop(cli);

        let mut raw = String::from("GET / HTTP/1.1\r\n");
        for i in 0..13 {
            let prefix = format!("X-Pad-{i:02}: ");
            let pad = "b".repeat(MAX_HEADER_LINE_BYTES - prefix.len());
            raw.push_str(&prefix);
            raw.push_str(&pad);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        let outcome = exchange(&raw);
        assert!(
            matches!(
                outcome,
                HttpReadOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "HTTP headers exceed 96 KiB limit"
                )
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn slh_dsa_256s_voucher_and_payment_headers_pass_while_oversized_and_ordinary_headers_reject_431()
     {
        assert_eq!(MAX_HEAD_BYTES, 96 * 1024);
        assert_eq!(MAX_HEADER_LINE_BYTES, 8 * 1024);
        assert_eq!(MAX_VOUCHER_HEADER_LINE_BYTES, 80 * 1024);

        let slh_voucher_val = format!("xcrchan1_{}", "a".repeat(62 * 1024));
        for hdr_name in [
            "X-Credits-Stream-Voucher",
            "x-credits-stream-voucher",
            "X-XCR-Payment",
            "x-xcr-payment",
        ] {
            let req = format!(
                "GET /proxy/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n{hdr_name}: {slh_voucher_val}\r\n\r\n"
            );
            assert!(
                matches!(exchange(&req), HttpReadOutcome::Request(_)),
                "~62 KiB SLH-DSA-256s {hdr_name} header must pass framing"
            );

            let exact_prefix = format!("{hdr_name}: ");
            let exact = format!(
                "GET /proxy/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n{exact_prefix}{}\r\n\r\n",
                "b".repeat(MAX_VOUCHER_HEADER_LINE_BYTES - exact_prefix.len())
            );
            assert!(
                matches!(exchange(&exact), HttpReadOutcome::Request(_)),
                "exact 80 KiB {hdr_name} header must pass framing"
            );

            let over = format!(
                "GET /proxy/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n{exact_prefix}{}\r\n\r\n",
                "c".repeat(MAX_VOUCHER_HEADER_LINE_BYTES - exact_prefix.len() + 1)
            );
            let outcome = exchange(&over);
            assert!(
                matches!(
                    outcome,
                    HttpReadOutcome::Reject(
                        "431 Request Header Fields Too Large",
                        "a voucher header line exceeds 80 KiB"
                    )
                ),
                "> 80 KiB {hdr_name} header must be rejected with 431, got {outcome:?}"
            );
        }

        // Ordinary non-voucher headers remain strictly capped at 8 KiB.
        for ordinary_name in ["X-Ordinary", "Authorization"] {
            let prefix = format!("{ordinary_name}: ");
            let over = format!(
                "GET /proxy/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n{prefix}{}\r\n\r\n",
                "d".repeat(MAX_HEADER_LINE_BYTES - prefix.len() + 1)
            );
            let outcome = exchange(&over);
            assert!(
                matches!(
                    outcome,
                    HttpReadOutcome::Reject(
                        "431 Request Header Fields Too Large",
                        "a header line exceeds 8 KiB"
                    )
                ),
                "> 8 KiB ordinary {ordinary_name} header must be rejected with 431, got {outcome:?}"
            );
        }
    }

    #[test]
    fn the_65th_header_is_rejected() {
        assert_eq!(MAX_HEADER_LINES, 64);
        assert!(matches!(
            exchange(&header_block(64)),
            HttpReadOutcome::Request(_)
        ));
        let outcome = exchange(&header_block(65));
        assert!(
            matches!(
                outcome,
                HttpReadOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "too many header lines"
                )
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_header_line_over_8_kib_is_rejected() {
        assert_eq!(MAX_HEADER_LINE_BYTES, 8 * 1024);
        let name = "X-Pad: ";
        let exact = format!(
            "GET / HTTP/1.1\r\n{name}{}\r\n\r\n",
            "a".repeat(MAX_HEADER_LINE_BYTES - name.len())
        );
        assert!(
            matches!(exchange(&exact), HttpReadOutcome::Request(_)),
            "a header line of exactly 8 KiB must be accepted"
        );

        let over = format!(
            "GET / HTTP/1.1\r\n{name}{}\r\n\r\n",
            "a".repeat(MAX_HEADER_LINE_BYTES - name.len() + 1)
        );
        let outcome = exchange(&over);
        assert!(
            matches!(
                outcome,
                HttpReadOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "a header line exceeds 8 KiB"
                )
            ),
            "{outcome:?}"
        );

        let mut unfinished = b"GET / HTTP/1.1\r\n".to_vec();
        unfinished.extend(std::iter::repeat_n(b'Z', MAX_HEADER_LINE_BYTES + 1));
        let outcome = exchange_bytes(&unfinished);
        assert!(
            matches!(
                outcome,
                HttpReadOutcome::Reject(
                    "431 Request Header Fields Too Large",
                    "a header line exceeds 8 KiB"
                )
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn rejects_duplicate_stream_voucher_and_oversized_chunked_trailers_and_keeps_binary_body() {
        assert!(matches!(
            head(
                "POST /proxy HTTP/1.1\r\nX-Credits-Stream-Voucher: a\r\nX-Credits-Stream-Voucher: b"
            ),
            Err(("400 Bad Request", _))
        ));

        // Raw binary body bytes survive read_http_request_parts_since unmodified.
        let bin = vec![0x00, 0xff, 0xfe, 0x80, 0x01, 0xaa];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_http_request_parts_since(
                &mut s,
                16_384,
                HEADER_DEADLINE,
                REQUEST_DEADLINE,
                Instant::now(),
            )
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.write_all(
            format!(
                "POST /proxy/bin HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n",
                bin.len()
            )
            .as_bytes(),
        )
        .unwrap();
        cli.write_all(&bin).unwrap();
        drop(cli);
        match srv.join().unwrap() {
            HttpReadPartsOutcome::Request { body, .. } => assert_eq!(body, bin),
            _ => panic!("expected binary request"),
        }

        // Chunked trailers exceeding 8 KiB must be rejected.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf);
            let mut resp =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n".to_vec();
            for _ in 0..200 {
                resp.extend_from_slice(
                    b"X-Trailer: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
                );
            }
            resp.extend_from_slice(b"\r\n");
            let _ = s.write_all(&resp);
        });
        let mut stream = HttpResponseStream::start(
            addr,
            &addr.to_string(),
            "GET",
            "/",
            "",
            b"",
            Duration::from_secs(5),
        )
        .unwrap();
        let err = stream.read_to_end_limited(1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = srv.join();
    }
}
