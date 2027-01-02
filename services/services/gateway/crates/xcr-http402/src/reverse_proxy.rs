// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Turnkey zero-dependency HTTP/1.1 paid-API reverse proxy (`UpstreamTarget`, `PaidProxyConfig`,
//! `PaymentMode`, `ProxiedHttpResponse`, `forward_paid_request`).
//!
//! Enforces SSRF guards (blocking `0.0.0.0`, IPv6 `::`, and link-local / cloud metadata endpoints
//! such as `169.254.169.254`), strips hop-by-hop headers, strips incoming `Authorization` and
//! `X-Credits-*` headers so callers can never spoof payment headers or leak credentials upstream,
//! rejects path-traversal and request-smuggling vectors, and injects trusted `X-Credits-Paid-*`
//! verification headers.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::time::{Duration, Instant};

use xcr_primitives::Amount;

/// Default upstream connection and response read deadline (`15s`).
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default cap on buffered upstream HTTP response bodies (`8 MiB`).
pub const DEFAULT_MAX_PROXY_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Default mount prefix on the public gateway listener (`"/proxy"`).
pub const DEFAULT_PROXY_MOUNT_PREFIX: &str = "/proxy";
/// Default per-request price in bits (`10 * MIN_BASE_FEE_BITS` = `100_000_000` bits = `0.0001 XCR`)
/// when `--proxy-upstream` is configured.
pub const DEFAULT_PROXY_PRICE_BITS: u128 = xcr_primitives::MIN_BASE_FEE_BITS * 10;

/// Trusted upstream header carrying the verified settled or deducted amount in bits.
pub const HEADER_PAID_BITS: &str = "X-Credits-Paid-Bits";
/// Trusted upstream header carrying the verified payment identifier (`tx_id` or `channel_id`).
pub const HEADER_PAYMENT_ID: &str = "X-Credits-Payment-Id";
/// Trusted upstream header naming how the call was paid (`fast-transfer` or `payment-channel`).
pub const HEADER_PAYMENT_MODE: &str = "X-Credits-Payment-Mode";
/// Client request header presenting a funded payment-channel voucher (`xcrchan1_...`).
pub const HEADER_STREAM_VOUCHER: &str = "X-Credits-Stream-Voucher";

const MAX_UPSTREAM_HEAD_BYTES: usize = 32 * 1024;
const MAX_UPSTREAM_HEADER_LINES: usize = 128;

/// Verified settlement mechanism used to authorize a proxied API call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentMode {
    /// Single-request 1-RTT transfer receipt verified through `Http402Gate`.
    FastTransfer,
    /// Metered payment-channel voucher verified through `StreamHub`.
    PaymentChannel,
}

impl PaymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FastTransfer => "fast-transfer",
            Self::PaymentChannel => "payment-channel",
        }
    }
}

impl fmt::Display for PaymentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced when validating an upstream URL, checking incoming request safety, or
/// forwarding an HTTP/1.1 call to the upstream service.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyError {
    InvalidUpstreamUrl(String),
    SsrfBlocked(String),
    InvalidRequest(String),
    PathTraversal(String),
    RequestSmuggling(String),
    UpstreamTimeout(String),
    UpstreamUnreachable(String),
    MalformedUpstreamResponse(String),
    ResponseTooLarge { limit: usize },
}

impl ProxyError {
    /// HTTP/1.1 status line matching this proxy failure when reported to the downstream client.
    pub fn http_status(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) | Self::PathTraversal(_) | Self::RequestSmuggling(_) => {
                "400 Bad Request"
            }
            Self::SsrfBlocked(_) => "403 Forbidden",
            Self::UpstreamTimeout(_) => "504 Gateway Timeout",
            Self::InvalidUpstreamUrl(_)
            | Self::UpstreamUnreachable(_)
            | Self::MalformedUpstreamResponse(_)
            | Self::ResponseTooLarge { .. } => "502 Bad Gateway",
        }
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUpstreamUrl(m)
            | Self::SsrfBlocked(m)
            | Self::InvalidRequest(m)
            | Self::PathTraversal(m)
            | Self::RequestSmuggling(m)
            | Self::UpstreamTimeout(m)
            | Self::UpstreamUnreachable(m)
            | Self::MalformedUpstreamResponse(m) => f.write_str(m),
            Self::ResponseTooLarge { limit } => {
                write!(f, "upstream response exceeds {limit}-byte limit")
            }
        }
    }
}

impl std::error::Error for ProxyError {}

/// Validated `http://host:port[/base_path]` backend target for the paid reverse proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Canonical hostname, IPv4 literal, or unbracketed IPv6 literal (e.g. `"::1"`).
    pub host: String,
    /// Upstream TCP port (`1..=65535`).
    pub port: u16,
    /// Normalized base path prefix (`""` for root, or `"/base"` without trailing slash).
    pub base_path: String,
    /// Permits loopback (`127.0.0.0/8`, `::1`, `localhost`) and RFC-1918 LAN backends when `true`
    /// (the default), while unconditionally blocking unspecified (`0.0.0.0`, `::`) and cloud
    /// metadata / link-local addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
    /// `100.100.100.200`).
    pub allow_private_loopback: bool,
}

impl UpstreamTarget {
    /// Parses `http://host[:port][/base_path]` with `allow_private_loopback = true`.
    pub fn parse(url: &str) -> Result<Self, ProxyError> {
        Self::parse_with_options(url, true)
    }

    /// Parses `http://host[:port][/base_path]` with explicit `allow_private_loopback` policy.
    pub fn parse_with_options(url: &str, allow_private_loopback: bool) -> Result<Self, ProxyError> {
        if url.is_empty() {
            return Err(ProxyError::InvalidUpstreamUrl(
                "upstream URL must not be empty".into(),
            ));
        }
        if url
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'#' | b'?'))
        {
            return Err(ProxyError::InvalidUpstreamUrl(
                "upstream URL contains control characters, whitespace, query, or fragment".into(),
            ));
        }
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            ProxyError::InvalidUpstreamUrl(
                "only http:// upstream URLs are supported by the pure-std reverse proxy".into(),
            )
        })?;
        let (authority, raw_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(ProxyError::InvalidUpstreamUrl(
                "upstream URL host must not be empty".into(),
            ));
        }
        if authority.contains('@') {
            return Err(ProxyError::InvalidUpstreamUrl(
                "credentials in upstream URL are not permitted".into(),
            ));
        }

        let (host, port) = parse_authority(authority, allow_private_loopback)?;
        let base_path = normalize_base_path(raw_path)?;

        Ok(Self {
            host,
            port,
            base_path,
            allow_private_loopback,
        })
    }

    /// Canonical `Host` header sent to the upstream server.
    pub fn host_header(&self) -> String {
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Resolves and validates candidate upstream socket addresses against the SSRF policy,
    /// preferring IPv4 addresses before IPv6 so `localhost` connects immediately to IPv4-only
    /// local servers on Windows.
    pub fn resolve_socket_addrs(&self) -> Result<Vec<SocketAddr>, ProxyError> {
        if !self.allow_private_loopback && is_localhost_hostname(&self.host) {
            return Err(ProxyError::SsrfBlocked(
                "loopback host `localhost` is blocked when allow_private_loopback is false".into(),
            ));
        }
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            validate_upstream_ip(ip, self.allow_private_loopback)?;
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        let resolved: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| {
                ProxyError::UpstreamUnreachable(format!(
                    "failed to resolve upstream host `{}`: {e}",
                    self.host
                ))
            })?
            .collect();
        if resolved.is_empty() {
            return Err(ProxyError::UpstreamUnreachable(format!(
                "upstream host `{}` resolved to no addresses",
                self.host
            )));
        }
        for addr in &resolved {
            validate_upstream_ip(addr.ip(), self.allow_private_loopback)?;
        }
        let mut ordered = Vec::with_capacity(resolved.len());
        for addr in &resolved {
            if addr.is_ipv4() {
                ordered.push(*addr);
            }
        }
        for addr in &resolved {
            if addr.is_ipv6() {
                ordered.push(*addr);
            }
        }
        Ok(ordered)
    }
}

impl FromStr for UpstreamTarget {
    type Err = ProxyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(f, "http://{host}:{}{}", self.port, self.base_path)
    }
}

/// Configuration for the turnkey HTTP-402 paid-API reverse proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidProxyConfig {
    pub upstream: UpstreamTarget,
    pub default_price: Amount,
    pub route_prices: Vec<(String, Amount)>,
    pub mount_prefix: String,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl PaidProxyConfig {
    /// Creates a configuration pointing at `upstream` with `default_price`, mounted at `"/proxy"`,
    /// `15s` timeout, and `8 MiB` response body cap.
    pub fn new(upstream: UpstreamTarget, default_price: Amount) -> Self {
        Self {
            upstream,
            default_price,
            route_prices: Vec::new(),
            mount_prefix: DEFAULT_PROXY_MOUNT_PREFIX.to_owned(),
            timeout: DEFAULT_PROXY_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_PROXY_RESPONSE_BYTES,
        }
    }

    pub fn with_mount_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mount_prefix = prefix.into();
        self
    }

    pub fn with_route_price(mut self, route: impl Into<String>, price: Amount) -> Self {
        self.route_prices.push((route.into(), price));
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Parses a `--proxy-route /path=bits` CLI pricing override specification.
    pub fn parse_route_price(spec: &str) -> Result<(String, Amount), ProxyError> {
        let (raw_route, raw_bits) = spec.split_once('=').ok_or_else(|| {
            ProxyError::InvalidRequest(format!("expected `/path=bits`, got `{spec}`"))
        })?;
        let route = normalize_route_prefix(raw_route.trim())?;
        let bits: u128 = raw_bits.trim().parse().map_err(|_| {
            ProxyError::InvalidRequest(format!(
                "route price bits must be a positive integer, got `{}`",
                raw_bits.trim()
            ))
        })?;
        if bits == 0 {
            return Err(ProxyError::InvalidRequest(
                "route price bits must be at least 1".into(),
            ));
        }
        Ok((route, Amount::from_bits(bits)))
    }

    /// Validates mount prefix, prices, timeout, and response size bounds.
    pub fn validate(&self) -> Result<(), ProxyError> {
        let _ = normalize_route_prefix(&self.mount_prefix)?;
        if self.default_price.is_zero() {
            return Err(ProxyError::InvalidRequest(
                "paid proxy default_price must be greater than zero".into(),
            ));
        }
        for (route, price) in &self.route_prices {
            let _ = normalize_route_prefix(route)?;
            if price.is_zero() {
                return Err(ProxyError::InvalidRequest(format!(
                    "route `{route}` price must be greater than zero"
                )));
            }
        }
        if self.timeout.is_zero() {
            return Err(ProxyError::InvalidRequest(
                "paid proxy timeout must be greater than zero".into(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(ProxyError::InvalidRequest(
                "paid proxy max_response_bytes must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Normalized mount prefix (`"/"` or `"/prefix"` without trailing slash).
    pub fn normalized_mount_prefix(&self) -> Result<String, ProxyError> {
        normalize_route_prefix(&self.mount_prefix)
    }

    /// True if `raw_path` falls under `mount_prefix` (even if subsequent segments contain `..` or
    /// percent-encoded unreserved characters, so the gateway routes traversal or encoded paths to
    /// the proxy handler for canonical pricing or `400 Bad Request`).
    pub fn matches_mount_prefix(&self, raw_path: &str) -> bool {
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let Ok(mount) = self.normalized_mount_prefix() else {
            return false;
        };
        if path_has_prefix(path, &mount) {
            return true;
        }
        sanitize_path_segments(path).is_ok_and(|clean| path_has_prefix(&clean, &mount))
    }

    /// Computes the required [`Amount`] for `path`: matches the longest prefix in `route_prices`
    /// (supporting both full paths under `mount_prefix` and relative endpoint paths) or falls back
    /// to `default_price` when `path` is under `mount_prefix`. Returns `None` if `path` is outside
    /// `mount_prefix` or contains path traversal / invalid characters.
    pub fn price_for_path(&self, path: &str) -> Option<Amount> {
        let (clean_path, _) = split_and_validate_target(path).ok()?;
        let mount = self.normalized_mount_prefix().ok()?;
        if !path_has_prefix(&clean_path, &mount) {
            return None;
        }

        let mut best: Option<(usize, Amount)> = None;
        for (route, price) in &self.route_prices {
            let Ok(norm_route) = normalize_route_prefix(route) else {
                continue;
            };
            let full_route = if mount == "/" || path_has_prefix(&norm_route, &mount) {
                norm_route
            } else if norm_route == "/" {
                mount.clone()
            } else {
                format!("{mount}{norm_route}")
            };
            if path_has_prefix(&clean_path, &full_route) {
                let len = full_route.len();
                if best.is_none_or(|(best_len, _)| len >= best_len) {
                    best = Some((len, *price));
                }
            }
        }
        Some(best.map_or(self.default_price, |(_, amt)| amt))
    }

    /// Validates an incoming request target (`path[?query]`) and maps it onto the upstream target
    /// path (`upstream.base_path` + suffix after `mount_prefix` + optional `?query`).
    pub fn upstream_target_for(&self, path_and_query: &str) -> Result<String, ProxyError> {
        let (clean_path, query) = split_and_validate_target(path_and_query)?;
        let mount = self.normalized_mount_prefix()?;
        if !path_has_prefix(&clean_path, &mount) {
            return Err(ProxyError::InvalidRequest(format!(
                "request path `{clean_path}` is outside mount prefix `{mount}`"
            )));
        }
        let suffix = if mount == "/" {
            clean_path.as_str()
        } else {
            &clean_path[mount.len()..]
        };
        let mut target = if self.upstream.base_path.is_empty() {
            if suffix.is_empty() {
                String::from("/")
            } else {
                suffix.to_owned()
            }
        } else if suffix.is_empty() {
            self.upstream.base_path.clone()
        } else {
            format!("{}{suffix}", self.upstream.base_path)
        };
        if let Some(q) = query {
            target.push('?');
            target.push_str(q);
        }
        Ok(target)
    }
}

/// Decoded, size-bounded HTTP/1.1 response returned by the upstream backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxiedHttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Extracts raw `(Name, Value)` header pairs from an HTTP/1.1 request head.
pub fn extract_raw_headers(raw_http: &str) -> Result<Vec<(String, String)>, ProxyError> {
    let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
    let mut lines = head.split("\r\n");
    let _request_line = lines.next();
    let mut out = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(ProxyError::InvalidRequest(
                "malformed HTTP header line".into(),
            ));
        };
        out.push((name.trim().to_owned(), val.trim().to_owned()));
    }
    Ok(out)
}

/// Validates and forwards a paid HTTP/1.1 request to `config.upstream`, stripping hop-by-hop and
/// spoofable auth/payment headers, injecting trusted `X-Credits-*` payment proof headers, and
/// returning the bounded upstream response.
#[allow(clippy::too_many_arguments)]
pub fn forward_paid_request(
    config: &PaidProxyConfig,
    method: &str,
    path_and_query: &str,
    client_headers: &[(String, String)],
    body: &[u8],
    paid_bits: u128,
    payment_id: &str,
    payment_mode: PaymentMode,
) -> Result<ProxiedHttpResponse, ProxyError> {
    config.validate()?;
    validate_http_method(method)?;
    validate_payment_id(payment_id)?;
    let upstream_target = config.upstream_target_for(path_and_query)?;
    let forwarded_headers = sanitize_client_headers(client_headers, body.len())?;

    let deadline = Instant::now() + config.timeout;
    let candidate_addrs = config.upstream.resolve_socket_addrs()?;
    let mut stream = connect_upstream(&candidate_addrs, deadline)?;
    let _ = stream.set_nodelay(true);

    let host_hdr = config.upstream.host_header();
    let mut wire_req = Vec::with_capacity(512 + body.len());
    let _ = write!(
        wire_req,
        "{method} {upstream_target} HTTP/1.1\r\nHost: {host_hdr}\r\n"
    );
    for (name, val) in &forwarded_headers {
        let _ = write!(wire_req, "{name}: {val}\r\n");
    }
    let _ = write!(
        wire_req,
        "{HEADER_PAID_BITS}: {paid_bits}\r\n{HEADER_PAYMENT_ID}: {payment_id}\r\n{HEADER_PAYMENT_MODE}: {}\r\n",
        payment_mode.as_str()
    );
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        let _ = write!(wire_req, "Content-Length: {}\r\n", body.len());
    }
    wire_req.extend_from_slice(b"Connection: close\r\n\r\n");
    wire_req.extend_from_slice(body);

    write_all_until(&mut stream, &wire_req, deadline)?;
    stream
        .flush()
        .map_err(|e| map_io_err(e, "upstream flush"))?;

    read_upstream_response(stream, method, config.max_response_bytes, deadline)
}

fn parse_authority(
    authority: &str,
    allow_private_loopback: bool,
) -> Result<(String, u16), ProxyError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_str, tail)) = after_open.split_once(']') else {
            return Err(ProxyError::InvalidUpstreamUrl(
                "unclosed IPv6 bracket in upstream authority".into(),
            ));
        };
        let v6: Ipv6Addr = v6_str.parse().map_err(|_| {
            ProxyError::InvalidUpstreamUrl(format!("invalid IPv6 literal `[{v6_str}]`"))
        })?;
        let port = if tail.is_empty() {
            80
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(ProxyError::InvalidUpstreamUrl(
                "unexpected characters after IPv6 literal".into(),
            ));
        };
        validate_upstream_ip(IpAddr::V6(v6), allow_private_loopback)?;
        return Ok((v6.to_string(), port));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(ProxyError::InvalidUpstreamUrl(
            "misplaced bracket in upstream host".into(),
        ));
    }
    let (host_part, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(ProxyError::InvalidUpstreamUrl(
                    "IPv6 upstream host must be enclosed in brackets (e.g. [::1]:8000)".into(),
                ));
            }
            (h, parse_port(p)?)
        }
        None => (authority, 80),
    };
    if host_part.is_empty() {
        return Err(ProxyError::InvalidUpstreamUrl(
            "upstream host must not be empty".into(),
        ));
    }
    if let Ok(v4) = host_part.parse::<Ipv4Addr>() {
        validate_upstream_ip(IpAddr::V4(v4), allow_private_loopback)?;
        return Ok((v4.to_string(), port));
    }

    validate_dns_hostname(host_part)?;
    if !allow_private_loopback && is_localhost_hostname(host_part) {
        return Err(ProxyError::SsrfBlocked(
            "loopback host `localhost` is blocked when allow_private_loopback is false".into(),
        ));
    }
    Ok((host_part.to_ascii_lowercase(), port))
}

fn parse_port(s: &str) -> Result<u16, ProxyError> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::InvalidUpstreamUrl(format!(
            "invalid upstream port `{s}`"
        )));
    }
    let port: u16 = s.parse().map_err(|_| {
        ProxyError::InvalidUpstreamUrl(format!("upstream port `{s}` out of u16 range"))
    })?;
    if port == 0 {
        return Err(ProxyError::InvalidUpstreamUrl(
            "upstream port 0 is not valid".into(),
        ));
    }
    Ok(port)
}

fn validate_dns_hostname(host: &str) -> Result<(), ProxyError> {
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return Err(ProxyError::InvalidUpstreamUrl(format!(
            "invalid upstream hostname `{host}`"
        )));
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ProxyError::InvalidUpstreamUrl(format!(
                "invalid upstream hostname `{host}`"
            )));
        }
        last_label = label;
    }
    // Reject non-canonical numeric/hex IPv4 encodings (e.g. `2852039166`, `0x7f.0.0.1`, `127.1`, `0177.0.0.1`).
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label
            .strip_prefix("0x")
            .or_else(|| last_label.strip_prefix("0X"))
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ProxyError::InvalidUpstreamUrl(format!(
            "non-canonical numeric IP encoding `{host}` is not permitted"
        )));
    }
    Ok(())
}

fn is_localhost_hostname(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
}

/// Enforces SSRF IP rules on canonicalized IPv4 / IPv6 addresses.
pub fn validate_upstream_ip(ip: IpAddr, allow_private_loopback: bool) -> Result<(), ProxyError> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_unspecified() || octets[0] == 0 {
                return Err(ProxyError::SsrfBlocked(format!(
                    "unspecified address `{v4}` is not a valid upstream target"
                )));
            }
            // Block entire 169.254.0.0/16 link-local range (cloud metadata 169.254.169.254, ECS 169.254.170.2)
            // and Alibaba cloud metadata 100.100.100.200 unconditionally.
            if v4.is_link_local() || octets == [100, 100, 100, 200] {
                return Err(ProxyError::SsrfBlocked(format!(
                    "link-local / cloud metadata address `{v4}` is blocked (SSRF protection)"
                )));
            }
            if v4.is_multicast() || v4.is_broadcast() {
                return Err(ProxyError::SsrfBlocked(format!(
                    "multicast/broadcast address `{v4}` is blocked"
                )));
            }
            if !allow_private_loopback
                && (v4.is_loopback()
                    || v4.is_private()
                    || v4.is_documentation()
                    || (octets[0] == 100 && (64..128).contains(&octets[1]))
                    || octets[0] >= 240)
            {
                return Err(ProxyError::SsrfBlocked(format!(
                    "private or loopback address `{v4}` is blocked by upstream policy"
                )));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_unspecified() {
                return Err(ProxyError::SsrfBlocked(format!(
                    "unspecified IPv6 address `{v6}` is not a valid upstream target"
                )));
            }
            // IPv6 link-local fe80::/10, deprecated site-local fec0::/10, discard-only 100::/64,
            // NAT64 translation prefixes 64:ff9b::/96 and 64:ff9b:1::/48, and cloud metadata fd00:ec2::254.
            let is_v6_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_v6_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_v6_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_v6_nat64 = (segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0)
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001);
            let is_cloud_metadata_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if is_v6_link_local
                || is_v6_site_local
                || is_v6_discard
                || is_v6_nat64
                || is_cloud_metadata_v6
            {
                return Err(ProxyError::SsrfBlocked(format!(
                    "link-local, site-local, discard, NAT64, or cloud metadata IPv6 address `{v6}` is blocked (SSRF protection)"
                )));
            }
            if v6.is_multicast() {
                return Err(ProxyError::SsrfBlocked(format!(
                    "multicast IPv6 address `{v6}` is blocked"
                )));
            }
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            if !allow_private_loopback && (v6.is_loopback() || is_ula || is_doc) {
                return Err(ProxyError::SsrfBlocked(format!(
                    "private or loopback IPv6 address `{v6}` is blocked by upstream policy"
                )));
            }
            Ok(())
        }
    }
}

fn normalize_base_path(raw_path: &str) -> Result<String, ProxyError> {
    if raw_path.is_empty() || raw_path == "/" {
        return Ok(String::new());
    }
    let clean = sanitize_path_segments(raw_path)
        .map_err(|e| ProxyError::InvalidUpstreamUrl(e.to_string()))?;
    Ok(clean.trim_end_matches('/').to_owned())
}

fn normalize_route_prefix(prefix: &str) -> Result<String, ProxyError> {
    if prefix.is_empty() || !prefix.starts_with('/') {
        return Err(ProxyError::InvalidRequest(format!(
            "route prefix `{prefix}` must start with `/`"
        )));
    }
    if prefix.contains('?') || prefix.contains('#') {
        return Err(ProxyError::InvalidRequest(format!(
            "route prefix `{prefix}` must not contain query or fragment"
        )));
    }
    let clean = sanitize_path_segments(prefix)?;
    if clean == "/" {
        Ok(clean)
    } else {
        Ok(clean.trim_end_matches('/').to_owned())
    }
}

/// Splits `path[?query]` and rejects CR/LF, control characters, backslashes, encoded slashes/NULs,
/// empty `//` segments, and `.` / `..` path traversal segments.
pub fn split_and_validate_target(
    path_and_query: &str,
) -> Result<(String, Option<&str>), ProxyError> {
    if path_and_query.is_empty() || !path_and_query.starts_with('/') {
        return Err(ProxyError::InvalidRequest(
            "request target must start with `/`".into(),
        ));
    }
    if path_and_query
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
    {
        return Err(ProxyError::InvalidRequest(
            "request target contains control characters, whitespace, or fragment".into(),
        ));
    }
    let (raw_path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let clean_path = sanitize_path_segments(raw_path)?;
    Ok((clean_path, query))
}

fn sanitize_path_segments(raw_path: &str) -> Result<String, ProxyError> {
    if !raw_path.starts_with('/') {
        return Err(ProxyError::InvalidRequest(
            "path must start with `/`".into(),
        ));
    }
    if raw_path
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\')
    {
        return Err(ProxyError::PathTraversal(
            "path contains control characters, whitespace, or backslash".into(),
        ));
    }
    if raw_path == "/" {
        return Ok(String::from("/"));
    }

    let trailing_slash = raw_path.ends_with('/');
    let mut normalized = String::with_capacity(raw_path.len());
    for seg in raw_path[1..].split('/') {
        if seg.is_empty() {
            // Skip trailing empty segment when `raw_path` ends with `/`, but reject `//` mid-path
            // so `/proxy//expensive` can never bypass per-route pricing.
            continue;
        }
        let canon_seg = canonicalize_percent_segment(seg)?;
        if canon_seg == "." || canon_seg == ".." {
            return Err(ProxyError::PathTraversal(
                "dot path traversal segments (`.` or `..`) are not permitted".into(),
            ));
        }
        normalized.push('/');
        normalized.push_str(&canon_seg);
    }
    if raw_path[1..]
        .trim_end_matches('/')
        .split('/')
        .any(str::is_empty)
        && normalized != "/"
    {
        return Err(ProxyError::PathTraversal(
            "consecutive slashes (`//`) in path are not permitted".into(),
        ));
    }
    if normalized.is_empty() {
        return Ok(String::from("/"));
    }
    if trailing_slash && !normalized.ends_with('/') {
        normalized.push('/');
    }
    Ok(normalized)
}

/// Validates and canonicalizes percent-encoding in a single path segment:
/// - Rejects incomplete/malformed `%` sequences and encoded NUL, CR, LF, `/`, `\`.
/// - Decodes RFC 3986 unreserved ASCII characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) to
///   their literal ASCII bytes so `/proxy/v1/%63hat` always matches `/proxy/v1/chat` and is
///   forwarded in exact canonical form to the upstream.
/// - Re-emits all other percent-encoded bytes as uppercase `%XX`.
fn canonicalize_percent_segment(seg: &str) -> Result<String, ProxyError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProxyError::InvalidRequest(
                    "incomplete percent-encoding in request path".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                ProxyError::InvalidRequest("malformed percent-encoding in request path".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                ProxyError::InvalidRequest("malformed percent-encoding in request path".into())
            })?;
            let byte = (hi << 4) | lo;
            if matches!(byte, 0x00 | b'\r' | b'\n' | b'/' | b'\\') {
                return Err(ProxyError::PathTraversal(
                    "encoded slash, backslash, NUL, or newline in request path is blocked".into(),
                ));
            }
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_has_prefix(path: &str, norm_prefix: &str) -> bool {
    if norm_prefix == "/" {
        return path.starts_with('/');
    }
    path == norm_prefix
        || (path.starts_with(norm_prefix) && path.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_valid_header_value(val: &str) -> bool {
    val.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

fn validate_http_method(method: &str) -> Result<(), ProxyError> {
    if method.is_empty() || method.len() > 16 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ProxyError::InvalidRequest(format!(
            "invalid HTTP method `{method}`"
        )));
    }
    Ok(())
}

fn validate_payment_id(payment_id: &str) -> Result<(), ProxyError> {
    if payment_id.is_empty()
        || payment_id.len() > 256
        || !payment_id.bytes().all(|b| (0x21..0x7f).contains(&b))
    {
        return Err(ProxyError::InvalidRequest(
            "invalid payment identifier for X-Credits-Payment-Id".into(),
        ));
    }
    Ok(())
}

fn is_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_stripped_client_header(lower_name: &str) -> bool {
    is_hop_by_hop_header(lower_name)
        || matches!(
            lower_name,
            "host"
                | "content-length"
                | "expect"
                | "authorization"
                | "x-xcr-payment"
                | "x-xcr-csrf"
                | "x-xcr-token"
        )
        || lower_name.starts_with("x-credits-")
}

fn sanitize_client_headers(
    client_headers: &[(String, String)],
    body_len: usize,
) -> Result<Vec<(String, String)>, ProxyError> {
    if client_headers.len() > MAX_UPSTREAM_HEADER_LINES {
        return Err(ProxyError::InvalidRequest(
            "too many HTTP request headers".into(),
        ));
    }
    let mut seen_te = false;
    let mut seen_cl: Option<usize> = None;
    let mut connection_tokens: Vec<String> = Vec::new();

    for (raw_name, raw_val) in client_headers {
        if raw_name.is_empty() || !raw_name.bytes().all(is_token_byte) {
            return Err(ProxyError::InvalidRequest(format!(
                "invalid HTTP header name `{raw_name}`"
            )));
        }
        if !is_valid_header_value(raw_val) {
            return Err(ProxyError::InvalidRequest(format!(
                "HTTP header `{raw_name}` contains CR/LF or non-printable bytes"
            )));
        }
        let lower = raw_name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if seen_te || seen_cl.is_some() {
                return Err(ProxyError::RequestSmuggling(
                    "conflicting or duplicate Transfer-Encoding / Content-Length headers".into(),
                ));
            }
            seen_te = true;
        } else if lower == "content-length" {
            if seen_te || seen_cl.is_some() {
                return Err(ProxyError::RequestSmuggling(
                    "conflicting or duplicate Content-Length / Transfer-Encoding headers".into(),
                ));
            }
            let trimmed = raw_val.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ProxyError::RequestSmuggling(
                    "malformed Content-Length header".into(),
                ));
            }
            let parsed: usize = trimmed.parse().map_err(|_| {
                ProxyError::RequestSmuggling("Content-Length overflows usize".into())
            })?;
            if parsed != body_len {
                return Err(ProxyError::RequestSmuggling(format!(
                    "Content-Length ({parsed}) does not match body length ({body_len})"
                )));
            }
            seen_cl = Some(parsed);
        } else if lower == "connection" {
            for tok in raw_val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.push(t);
                }
            }
        }
    }

    let mut sanitized = Vec::with_capacity(client_headers.len());
    for (raw_name, raw_val) in client_headers {
        let lower = raw_name.to_ascii_lowercase();
        if is_stripped_client_header(&lower) || connection_tokens.iter().any(|t| t == &lower) {
            continue;
        }
        sanitized.push((raw_name.clone(), raw_val.trim().to_owned()));
    }
    Ok(sanitized)
}

fn remaining_timeout(deadline: Instant, context: &str) -> Result<Duration, ProxyError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        Err(ProxyError::UpstreamTimeout(format!(
            "timed out during {context}"
        )))
    } else {
        Ok(rem)
    }
}

fn map_io_err(err: io::Error, context: &str) -> ProxyError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            ProxyError::UpstreamTimeout(format!("{context} timed out: {err}"))
        }
        _ => ProxyError::UpstreamUnreachable(format!("{context}: {err}")),
    }
}

fn connect_upstream(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, ProxyError> {
    let mut last_err = None;
    for addr in addrs {
        let rem = remaining_timeout(deadline, "upstream TCP connect")?;
        match TcpStream::connect_timeout(addr, rem) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(map_io_err(e, "upstream TCP connect")),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ProxyError::UpstreamUnreachable("no upstream socket addresses available".into())
    }))
}

fn write_all_until(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), ProxyError> {
    let mut written = 0;
    while written < bytes.len() {
        let rem = remaining_timeout(deadline, "upstream request write")?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|e| map_io_err(e, "set_write_timeout"))?;
        let end = bytes.len().min(written + 64 * 1024);
        match stream.write(&bytes[written..end]) {
            Ok(0) => {
                return Err(ProxyError::UpstreamUnreachable(
                    "upstream closed connection while receiving request".into(),
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(map_io_err(e, "upstream request write")),
        }
    }
    Ok(())
}

enum ResponseFraming {
    None,
    Chunked,
    ContentLength(usize),
    UntilClose,
}

fn read_upstream_response(
    stream: TcpStream,
    request_method: &str,
    max_response_bytes: usize,
    deadline: Instant,
) -> Result<ProxiedHttpResponse, ProxyError> {
    let rem = remaining_timeout(deadline, "upstream response head")?;
    stream
        .set_read_timeout(Some(rem))
        .map_err(|e| map_io_err(e, "set_read_timeout"))?;

    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut head_bytes = 0usize;

    let status_line = read_crlf_line(
        &mut reader,
        &mut head_bytes,
        MAX_UPSTREAM_HEAD_BYTES,
        deadline,
    )?;
    let (status_code, reason) = parse_status_line(&status_line)?;

    let mut raw_headers: Vec<(String, String)> = Vec::new();
    loop {
        if raw_headers.len() > MAX_UPSTREAM_HEADER_LINES {
            return Err(ProxyError::MalformedUpstreamResponse(
                "upstream sent too many response headers".into(),
            ));
        }
        let line = read_crlf_line(
            &mut reader,
            &mut head_bytes,
            MAX_UPSTREAM_HEAD_BYTES,
            deadline,
        )?;
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ProxyError::MalformedUpstreamResponse(
                "malformed upstream response header line".into(),
            ));
        };
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || !name.bytes().all(is_token_byte) || !is_valid_header_value(val) {
            return Err(ProxyError::MalformedUpstreamResponse(
                "invalid characters in upstream response header".into(),
            ));
        }
        raw_headers.push((name.to_owned(), val.to_owned()));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut content_type: Option<String> = None;

    for (name, val) in &raw_headers {
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if content_length.is_some() {
                return Err(ProxyError::MalformedUpstreamResponse(
                    "upstream sent both Transfer-Encoding and Content-Length".into(),
                ));
            }
            if val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else {
                return Err(ProxyError::MalformedUpstreamResponse(format!(
                    "unsupported upstream Transfer-Encoding `{val}`"
                )));
            }
        } else if lower == "content-length" {
            if is_chunked || content_length.is_some() {
                return Err(ProxyError::MalformedUpstreamResponse(
                    "upstream sent duplicate or conflicting Content-Length".into(),
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ProxyError::MalformedUpstreamResponse(
                    "invalid upstream Content-Length".into(),
                ));
            }
            let len: u64 = val.parse().map_err(|_| {
                ProxyError::MalformedUpstreamResponse("upstream Content-Length overflow".into())
            })?;
            if len > max_response_bytes as u64 {
                return Err(ProxyError::ResponseTooLarge {
                    limit: max_response_bytes,
                });
            }
            content_length = Some(len as usize);
        } else if lower == "connection" {
            for tok in val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.push(t);
                }
            }
        } else if lower == "content-type" && content_type.is_none() && !val.is_empty() {
            content_type = Some(val.clone());
        }
    }

    let mut extra_headers = Vec::new();
    for (name, val) in raw_headers {
        let lower = name.to_ascii_lowercase();
        if is_hop_by_hop_header(&lower)
            || matches!(
                lower.as_str(),
                "content-length" | "content-type" | "set-cookie"
            )
            || connection_tokens.iter().any(|t| t == &lower)
        {
            continue;
        }
        extra_headers.push((name, val));
    }

    let framing = if request_method == "HEAD"
        || (100..200).contains(&status_code)
        || status_code == 204
        || status_code == 304
    {
        ResponseFraming::None
    } else if is_chunked {
        ResponseFraming::Chunked
    } else if let Some(len) = content_length {
        ResponseFraming::ContentLength(len)
    } else {
        ResponseFraming::UntilClose
    };

    let body = read_response_body(&mut reader, framing, max_response_bytes, deadline)?;
    Ok(ProxiedHttpResponse {
        status_code,
        reason,
        content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        extra_headers,
        body,
    })
}

fn read_crlf_line(
    reader: &mut BufReader<TcpStream>,
    total: &mut usize,
    cap: usize,
    deadline: Instant,
) -> Result<String, ProxyError> {
    let rem = remaining_timeout(deadline, "upstream response header read")?;
    reader
        .get_ref()
        .set_read_timeout(Some(rem))
        .map_err(|e| map_io_err(e, "set_read_timeout"))?;
    let mut line = Vec::new();
    let max_take = cap.saturating_sub(*total) as u64 + 1;
    let n = reader
        .by_ref()
        .take(max_take)
        .read_until(b'\n', &mut line)
        .map_err(|e| map_io_err(e, "upstream response head"))?;
    *total += n;
    if n == 0 || line.last() != Some(&b'\n') {
        return Err(ProxyError::MalformedUpstreamResponse(
            "incomplete upstream HTTP response headers".into(),
        ));
    }
    if *total > cap {
        return Err(ProxyError::MalformedUpstreamResponse(
            "upstream HTTP response headers exceed 32 KiB limit".into(),
        ));
    }
    if line.ends_with(b"\r\n") {
        line.truncate(line.len() - 2);
    } else if line.ends_with(b"\n") {
        line.truncate(line.len() - 1);
    }
    if line.contains(&b'\r') || line.contains(&b'\0') {
        return Err(ProxyError::MalformedUpstreamResponse(
            "bare CR or NUL in upstream HTTP header".into(),
        ));
    }
    String::from_utf8(line)
        .map_err(|_| ProxyError::MalformedUpstreamResponse("non-UTF-8 upstream HTTP header".into()))
}

fn parse_status_line(line: &str) -> Result<(u16, String), ProxyError> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| {
            ProxyError::MalformedUpstreamResponse("malformed upstream HTTP status line".into())
        })?;
    let rest = rest.trim_start();
    if rest.len() < 3 || !rest.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        return Err(ProxyError::MalformedUpstreamResponse(
            "invalid upstream HTTP status code".into(),
        ));
    }
    let code: u16 = rest[..3].parse().map_err(|_| {
        ProxyError::MalformedUpstreamResponse("invalid upstream HTTP status code".into())
    })?;
    if !(100..=599).contains(&code) {
        return Err(ProxyError::MalformedUpstreamResponse(format!(
            "out-of-range upstream HTTP status code `{code}`"
        )));
    }
    let raw_reason = rest[3..].trim();
    if !is_valid_header_value(raw_reason) {
        return Err(ProxyError::MalformedUpstreamResponse(
            "invalid characters in upstream HTTP reason phrase".into(),
        ));
    }
    let reason = if raw_reason.is_empty() {
        default_reason_phrase(code).to_owned()
    } else {
        raw_reason.to_owned()
    };
    Ok((code, reason))
}

fn default_reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

fn read_response_body(
    reader: &mut BufReader<TcpStream>,
    framing: ResponseFraming,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ProxyError> {
    match framing {
        ResponseFraming::None => Ok(Vec::new()),
        ResponseFraming::ContentLength(expected) => {
            if expected > max_bytes {
                return Err(ProxyError::ResponseTooLarge { limit: max_bytes });
            }
            let mut out = Vec::with_capacity(expected.min(64 * 1024));
            let mut buf = [0u8; 8192];
            while out.len() < expected {
                let rem = remaining_timeout(deadline, "upstream response body")?;
                reader
                    .get_ref()
                    .set_read_timeout(Some(rem))
                    .map_err(|e| map_io_err(e, "set_read_timeout"))?;
                let want = (expected - out.len()).min(buf.len());
                match reader.read(&mut buf[..want]) {
                    Ok(0) => {
                        return Err(ProxyError::MalformedUpstreamResponse(
                            "upstream response body ended before Content-Length".into(),
                        ));
                    }
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(map_io_err(e, "upstream response body")),
                }
            }
            Ok(out)
        }
        ResponseFraming::UntilClose => {
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let rem = remaining_timeout(deadline, "upstream EOF body")?;
                reader
                    .get_ref()
                    .set_read_timeout(Some(rem))
                    .map_err(|e| map_io_err(e, "set_read_timeout"))?;
                match reader.read(&mut buf) {
                    Ok(0) => return Ok(out),
                    Ok(n) => {
                        if out.len() + n > max_bytes {
                            return Err(ProxyError::ResponseTooLarge { limit: max_bytes });
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(map_io_err(e, "upstream EOF body")),
                }
            }
        }
        ResponseFraming::Chunked => {
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let mut line_bytes = 0usize;
                let size_line = read_crlf_line(reader, &mut line_bytes, 1024, deadline)?;
                let hex_part = size_line.split(';').next().unwrap_or("").trim();
                if hex_part.is_empty() {
                    return Err(ProxyError::MalformedUpstreamResponse(
                        "empty chunk size in upstream chunked response".into(),
                    ));
                }
                let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                    ProxyError::MalformedUpstreamResponse(
                        "malformed chunk size in upstream chunked response".into(),
                    )
                })?;
                if chunk_len == 0 {
                    // Drain optional chunk trailers up to the terminating empty line.
                    let mut trailer_bytes = 0usize;
                    loop {
                        let tr = read_crlf_line(reader, &mut trailer_bytes, 8192, deadline)?;
                        if tr.is_empty() {
                            break;
                        }
                    }
                    return Ok(out);
                }
                if out.len().saturating_add(chunk_len) > max_bytes {
                    return Err(ProxyError::ResponseTooLarge { limit: max_bytes });
                }
                let mut remaining_chunk = chunk_len;
                while remaining_chunk > 0 {
                    let rem = remaining_timeout(deadline, "upstream chunk read")?;
                    reader
                        .get_ref()
                        .set_read_timeout(Some(rem))
                        .map_err(|e| map_io_err(e, "set_read_timeout"))?;
                    let want = remaining_chunk.min(buf.len());
                    match reader.read(&mut buf[..want]) {
                        Ok(0) => {
                            return Err(ProxyError::MalformedUpstreamResponse(
                                "upstream chunked response cut short".into(),
                            ));
                        }
                        Ok(n) => {
                            out.extend_from_slice(&buf[..n]);
                            remaining_chunk -= n;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(map_io_err(e, "upstream chunk read")),
                    }
                }
                let mut sep_bytes = 0usize;
                let sep = read_crlf_line(reader, &mut sep_bytes, 16, deadline)?;
                if !sep.is_empty() {
                    return Err(ProxyError::MalformedUpstreamResponse(
                        "missing CRLF after upstream chunk data".into(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn upstream_target_validates_urls_and_blocks_ssrf_metadata_and_unspecified_ips() {
        let v4 = UpstreamTarget::parse("http://127.0.0.1:8000/v1/api/").unwrap();
        assert_eq!(v4.host, "127.0.0.1");
        assert_eq!(v4.port, 8000);
        assert_eq!(v4.base_path, "/v1/api");
        assert_eq!(v4.host_header(), "127.0.0.1:8000");

        let v6 = UpstreamTarget::parse("http://[::1]:9001/inference").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 9001);
        assert_eq!(v6.base_path, "/inference");
        assert_eq!(v6.host_header(), "[::1]:9001");

        let local = UpstreamTarget::parse("http://localhost:11434").unwrap();
        assert_eq!(local.host, "localhost");
        assert_eq!(local.port, 11434);
        assert_eq!(local.base_path, "");

        // Always reject non-http schemes, credentials, CR/LF, empty hosts, unspecified & cloud metadata SSRF:
        for bad in [
            "",
            "https://127.0.0.1:8000",
            "ws://127.0.0.1:8000",
            "file:///etc/passwd",
            "http://",
            "http://:8000",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
            "http://user:pass@127.0.0.1:8000",
            "http://token@localhost:8000/v1",
            "http://127.0.0.1:8000/v1\r\nX-Injected: 1",
            "http://127.0.0.1:8000/v1/../admin",
            "http://0.0.0.0:8000",
            "http://0.1.2.3:8000",
            "http://[::]:8000",
            "http://169.254.169.254",
            "http://169.254.169.254:80/latest/meta-data/",
            "http://169.254.170.2:80/v2/credentials",
            "http://[::ffff:169.254.169.254]:80/latest/meta-data",
            "http://[fe80::1]:8080",
            "http://[fec0::1]:8080",
            "http://[100::1]:8080",
            "http://[64:ff9b::169.254.169.254]:80",
            "http://[64:ff9b:1::1]:8080",
            "http://[fd00:ec2::254]:80/latest/meta-data",
            "http://100.100.100.200/latest/meta-data",
            "http://2852039166:80",
            "http://0xa9fea9fe:80",
        ] {
            assert!(
                UpstreamTarget::parse(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        // When allow_private_loopback is false, loopback and RFC-1918 private LAN addresses are also blocked:
        for private in [
            "http://127.0.0.1:8000",
            "http://[::1]:8000",
            "http://localhost:8000",
            "http://10.0.0.5:8000",
            "http://192.168.1.20:8000",
            "http://172.16.5.4:8000",
        ] {
            assert!(
                matches!(
                    UpstreamTarget::parse_with_options(private, false),
                    Err(ProxyError::SsrfBlocked(_))
                ),
                "expected `{private}` to be SSRF-blocked when allow_private_loopback=false"
            );
        }
        assert!(UpstreamTarget::parse_with_options("http://93.184.216.34:8080/v1", false).is_ok());
    }

    #[test]
    fn route_price_matching_picks_longest_prefix_and_rejects_traversal() {
        let upstream = UpstreamTarget::parse("http://127.0.0.1:8000/backend").unwrap();
        let cfg = PaidProxyConfig::new(upstream, Amount::from_bits(100))
            .with_mount_prefix("/proxy")
            .with_route_price("/v1", Amount::from_bits(250))
            .with_route_price("/v1/chat", Amount::from_bits(800))
            .with_route_price("/proxy/v1/chat/premium", Amount::from_bits(2_500));

        assert_eq!(cfg.price_for_path("/api/state"), None);
        assert_eq!(cfg.price_for_path("/proxy_other/v1/chat"), None);
        assert_eq!(cfg.price_for_path("/proxy"), Some(Amount::from_bits(100)));
        assert_eq!(
            cfg.price_for_path("/proxy/health"),
            Some(Amount::from_bits(100))
        );
        assert_eq!(
            cfg.price_for_path("/proxy/v1/models"),
            Some(Amount::from_bits(250))
        );
        // Segment boundary: `/v1/chatbot` must NOT match `/v1/chat`, falls back to `/v1`!
        assert_eq!(
            cfg.price_for_path("/proxy/v1/chatbot"),
            Some(Amount::from_bits(250))
        );
        assert_eq!(
            cfg.price_for_path("/proxy/v1/chat?temperature=0"),
            Some(Amount::from_bits(800))
        );
        assert_eq!(
            cfg.price_for_path("/proxy/v1/chat/completions"),
            Some(Amount::from_bits(800))
        );
        assert_eq!(
            cfg.price_for_path("/proxy/v1/chat/premium/run"),
            Some(Amount::from_bits(2_500))
        );

        // Path traversal & encoded traversal rejected in both pricing and target mapping:
        for traversal in [
            "/proxy/../secret",
            "/proxy/v1/../../admin",
            "/proxy/%2e%2e/admin",
            "/proxy/v1/%2E%2E/chat",
            "/proxy/v1%2f..%2fadmin",
            "/proxy/v1\\..\\admin",
            "/proxy//v1/chat",
            "/proxy/v1/chat\r\nX-Evil: 1",
        ] {
            assert_eq!(cfg.price_for_path(traversal), None, "{traversal}");
            assert!(cfg.upstream_target_for(traversal).is_err(), "{traversal}");
        }

        assert_eq!(
            cfg.upstream_target_for("/proxy/v1/chat?stream=false")
                .unwrap(),
            "/backend/v1/chat?stream=false"
        );

        // Regression test (C-1): percent-encoded unreserved ASCII must canonicalize identically
        // for both route pricing and upstream forwarding (no 50,000x per-route pricing bypass).
        assert!(cfg.matches_mount_prefix("/%70roxy/v1/%63hat"));
        assert_eq!(
            cfg.price_for_path("/proxy/v1/%63hat"),
            cfg.price_for_path("/proxy/v1/chat")
        );
        assert_eq!(
            cfg.price_for_path("/proxy/v1/%63hat"),
            Some(Amount::from_bits(800))
        );
        assert_eq!(
            cfg.price_for_path("/%70roxy/%76%31/%63%68%61%74/premium"),
            Some(Amount::from_bits(2_500))
        );
        assert_eq!(
            cfg.upstream_target_for("/proxy/v1/%63hat?temperature=0")
                .unwrap(),
            "/backend/v1/chat?temperature=0"
        );
    }

    #[test]
    fn crlf_header_injection_and_request_smuggling_are_rejected() {
        let upstream = UpstreamTarget::parse("http://127.0.0.1:9").unwrap();
        let cfg = PaidProxyConfig::new(upstream, Amount::from_bits(100));

        // CR/LF in header value:
        let crlf_val = vec![(
            "X-Custom".to_owned(),
            "ok\r\nX-Credits-Paid-Bits: 999999".to_owned(),
        )];
        assert!(matches!(
            forward_paid_request(
                &cfg,
                "GET",
                "/proxy/test",
                &crlf_val,
                b"",
                100,
                "tx_1234567890abcdef",
                PaymentMode::FastTransfer,
            ),
            Err(ProxyError::InvalidRequest(_))
        ));

        // CR/LF in header name:
        let crlf_name = vec![("Bad\r\nName".to_owned(), "1".to_owned())];
        assert!(matches!(
            forward_paid_request(
                &cfg,
                "GET",
                "/proxy/test",
                &crlf_name,
                b"",
                100,
                "tx_1234567890abcdef",
                PaymentMode::FastTransfer,
            ),
            Err(ProxyError::InvalidRequest(_))
        ));

        // Conflicting Content-Length + Transfer-Encoding smuggling vector:
        let cl_te = vec![
            ("Content-Length".to_owned(), "4".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ];
        assert!(matches!(
            forward_paid_request(
                &cfg,
                "POST",
                "/proxy/test",
                &cl_te,
                b"test",
                100,
                "tx_1234567890abcdef",
                PaymentMode::FastTransfer,
            ),
            Err(ProxyError::RequestSmuggling(_))
        ));

        // Duplicate Content-Length headers:
        let dup_cl = vec![
            ("Content-Length".to_owned(), "4".to_owned()),
            ("Content-Length".to_owned(), "4".to_owned()),
        ];
        assert!(matches!(
            forward_paid_request(
                &cfg,
                "POST",
                "/proxy/test",
                &dup_cl,
                b"test",
                100,
                "tx_1234567890abcdef",
                PaymentMode::FastTransfer,
            ),
            Err(ProxyError::RequestSmuggling(_))
        ));
    }

    #[test]
    fn loopback_roundtrip_strips_spoofed_headers_injects_payment_proof_and_caps_response_size() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                let (head_end, body_len) = loop {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (pos + 4, cl);
                    }
                };
                while raw.len() < head_end + body_len {
                    let n = s.read(&mut buf).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
                let body =
                    String::from_utf8_lossy(&raw[head_end..head_end + body_len]).into_owned();
                let first = head.lines().next().unwrap();

                // Verify spoofed headers, Authorization, and hop-by-hop headers were stripped:
                let lower_head = head.to_ascii_lowercase();
                assert!(!lower_head.contains("authorization:"));
                assert!(!lower_head.contains("x-credits-spoofed:"));
                assert!(!lower_head.contains("x-credits-stream-voucher:"));
                assert!(!lower_head.contains("keep-alive:"));
                assert!(!lower_head.contains("x-hop-secret:"));
                assert!(!lower_head.contains("999999999"));

                if first.starts_with("GET /api/v1/status?verbose=1 ") {
                    assert!(head.contains("X-Credits-Paid-Bits: 250"));
                    assert!(head.contains("X-Credits-Payment-Id: abcd1234abcd1234"));
                    assert!(head.contains("X-Credits-Payment-Mode: fast-transfer"));
                    let resp_body = br#"{"status":"healthy"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Upstream-Node: local-1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        resp_body.len()
                    );
                    s.write_all(resp.as_bytes()).unwrap();
                    s.write_all(resp_body).unwrap();
                } else if first.starts_with("POST /api/v1/chat ") {
                    assert!(head.contains("X-Credits-Paid-Bits: 750"));
                    assert!(head.contains("X-Credits-Payment-Id: chan_feedface1234"));
                    assert!(head.contains("X-Credits-Payment-Mode: payment-channel"));
                    assert_eq!(body, r#"{"prompt":"hello"}"#);
                    // Reply using chunked transfer encoding to test chunked decoding:
                    s.write_all(
                        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .unwrap();
                    let part1 = br#"{"reply":"#;
                    let part2 = br#""world"}"#;
                    s.write_all(format!("{:x}\r\n", part1.len()).as_bytes())
                        .unwrap();
                    s.write_all(part1).unwrap();
                    s.write_all(b"\r\n").unwrap();
                    s.write_all(format!("{:x}\r\n", part2.len()).as_bytes())
                        .unwrap();
                    s.write_all(part2).unwrap();
                    s.write_all(b"\r\n0\r\n\r\n").unwrap();
                } else if first.starts_with("GET /api/v1/oversized ") {
                    let big = vec![b'Z'; 4096];
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                        big.len()
                    );
                    s.write_all(resp.as_bytes()).unwrap();
                    let _ = s.write_all(&big);
                } else {
                    panic!("unexpected upstream request line: {first}");
                }
            }
        });

        let upstream = UpstreamTarget::parse(&format!("http://{addr}/api")).unwrap();
        let cfg = PaidProxyConfig::new(upstream, Amount::from_bits(250))
            .with_mount_prefix("/proxy")
            .with_max_response_bytes(1024);

        let attack_headers = vec![
            (
                "Authorization".to_owned(),
                "XCR-402 secret_token".to_owned(),
            ),
            ("X-Credits-Paid-Bits".to_owned(), "999999999".to_owned()),
            ("X-Credits-Payment-Id".to_owned(), "forged_id".to_owned()),
            (
                "X-Credits-Payment-Mode".to_owned(),
                "forged_mode".to_owned(),
            ),
            ("X-Credits-Spoofed".to_owned(), "evil".to_owned()),
            (
                "X-Credits-Stream-Voucher".to_owned(),
                "xcrchan1_secret".to_owned(),
            ),
            (
                "Connection".to_owned(),
                "keep-alive, X-Hop-Secret".to_owned(),
            ),
            ("Keep-Alive".to_owned(), "timeout=5".to_owned()),
            ("X-Hop-Secret".to_owned(), "strip-me".to_owned()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ];

        // 1. GET round-trip:
        let get_resp = forward_paid_request(
            &cfg,
            "GET",
            "/proxy/v1/status?verbose=1",
            &attack_headers,
            b"",
            250,
            "abcd1234abcd1234",
            PaymentMode::FastTransfer,
        )
        .unwrap();
        assert_eq!(get_resp.status_code, 200);
        assert_eq!(get_resp.reason, "OK");
        assert_eq!(get_resp.content_type, "application/json");
        assert_eq!(get_resp.body, br#"{"status":"healthy"}"#);
        assert!(
            get_resp
                .extra_headers
                .contains(&("X-Upstream-Node".to_owned(), "local-1".to_owned()))
        );

        // 2. POST JSON + chunked response round-trip:
        let post_body = br#"{"prompt":"hello"}"#;
        let mut post_headers = attack_headers.clone();
        post_headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        post_headers.push(("Content-Length".to_owned(), post_body.len().to_string()));
        let post_resp = forward_paid_request(
            &cfg,
            "POST",
            "/proxy/v1/chat",
            &post_headers,
            post_body,
            750,
            "chan_feedface1234",
            PaymentMode::PaymentChannel,
        )
        .unwrap();
        assert_eq!(post_resp.status_code, 201);
        assert_eq!(post_resp.reason, "Created");
        assert_eq!(post_resp.body, br#"{"reply":"world"}"#);

        // 3. Response size cap enforcement:
        let oversized_err = forward_paid_request(
            &cfg,
            "GET",
            "/proxy/v1/oversized",
            &[],
            b"",
            250,
            "abcd1234abcd1234",
            PaymentMode::FastTransfer,
        )
        .unwrap_err();
        assert_eq!(oversized_err, ProxyError::ResponseTooLarge { limit: 1024 });

        server.join().unwrap();
    }
}
