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

//! Hardened zero-dependency HTTP/HTTPS client for `xcr-wallet` (`16 H-09`, `M-05`).
//!
//! - **SSRF & DNS-rebinding defense:** Pre-resolves every hostname (under a bounded
//!   [`DNS_RESOLVE_TIMEOUT`]) and validates **all** returned IPs against private (RFC 1918),
//!   link-local/cloud-metadata (`169.254.0.0/16`, `fe80::/10`, `fd00::/8`), CGNAT
//!   (`100.64.0.0/10`), RFC 5737 documentation (`192.0.2.0/24`, `198.51.100.0/24`,
//!   `203.0.113.0/24`), IPv6 site-local (`fec0::/10`), IPv6 documentation (`2001:db8::/32`),
//!   NAT64 (`64:ff9b::/96`), SIIT, 6to4, Teredo, multicast, and unspecified ranges. Loopback
//!   (`127.0.0.0/8`, `[::1]`, `localhost`) is **rejected by default** for untrusted
//!   payment/merchant/pay-button/reserves links on Mainnet & Testnet, and is permitted ONLY on
//!   `LocalDevnet` or with explicit [`HttpPolicy::allow_loopback`].
//! - **Working HTTPS transport (zero third-party crates):** Uses isolated OS `curl` resolved from
//!   trusted system paths (`%SystemRoot%\System32\curl.exe` on Windows, never bare relative
//!   `curl.exe`), with `-q` first, `--noproxy '*'`, `--proto =https`, `--proto-redir =https`,
//!   `--tlsv1.2`, `--max-redirs 0`, `--resolve host:port:pinned_ip`, cleared ambient proxy/config
//!   env vars, stdin `data-raw` piping (no sensitive payloads or headers on argv, and zero `@path`
//!   file exfiltration), hard streaming byte limits, and wall-clock deadlines.
//! - **Safe loopback HTTP:** Enforces a single total wall-clock deadline across connect/write/read
//!   and performs byte-level chunked transfer decoding before UTF-8 conversion (`M-05`).
//! - **HTTP 402 (`XCR-402`) Micropayments:** [`fetch_http402_challenge`] and
//!   [`pay_http402_resource`] automate `WWW-Authenticate: XCR-402` challenge discovery, Credits
//!   1-RTT stealth settlement, and authenticated resource retrieval.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_contracts::gateway_interop::{Http402Challenge, Http402Credential};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::wallet_file::WalletFile;

/// Default maximum response body size (`256 KiB`).
pub const MAX_HTTP_BODY: usize = 256 * 1024;

/// Maximum response header size (`32 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

/// Bounded wall-clock timeout for system DNS resolution (`to_socket_addrs`) so a hung resolver
/// cannot stall wallet or swap-maker threads indefinitely.
pub const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// SSRF and transport policy for outbound wallet HTTP/HTTPS requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpPolicy {
    /// Permit explicit loopback (`127.0.0.0/8`, `[::1]`, `localhost`) endpoints (including
    /// cleartext `http://` on loopback). Must stay `false` for untrusted remote payment links on
    /// Mainnet/Testnet to prevent loopback SSRF against local daemons (`16 H-09`).
    pub allow_loopback: bool,
    /// Optional flag permitting self-signed TLS strictly on loopback (e.g. local LND HTTPS).
    pub allow_insecure_loopback_tls: bool,
}

impl HttpPolicy {
    /// Strict remote-only policy: requires `https://` and globally routable public IPs only.
    pub const fn remote_only() -> Self {
        Self {
            allow_loopback: false,
            allow_insecure_loopback_tls: false,
        }
    }

    /// Explicit local-development policy: allows `http://`/`https://` to loopback (`127.0.0.1`,
    /// `[::1]`, `localhost`) in addition to public `https://`, while STILL blocking RFC 1918
    /// private networks, cloud metadata (`169.254/16`, `fd00::/8`), link-local, documentation
    /// ranges, and NAT64.
    pub const fn allow_loopback() -> Self {
        Self {
            allow_loopback: true,
            allow_insecure_loopback_tls: false,
        }
    }

    /// Default policy for the active wallet network: strict [`Self::remote_only`] on Mainnet and
    /// TestnetBeta; [`Self::allow_loopback`] on `LocalDevnet`.
    pub fn for_active_network() -> Self {
        match crate::cli_network() {
            NetworkProfile::LocalDevnet => Self::allow_loopback(),
            NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => Self::remote_only(),
        }
    }
}

/// Parsed URL components after syntax & scheme validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub is_loopback_literal: bool,
}

impl ParsedHttpUrl {
    /// Reconstructs the canonical normalized URL string directly from the validated components
    /// (lowercase scheme and host, bracketed IPv6 literal when needed, explicit non-default port,
    /// normalized path & query, fragment stripped, zero raw whitespace or parser-differential
    /// ambiguities; `S1-14`).
    pub fn canonical_url(&self) -> String {
        let scheme = if self.is_https { "https" } else { "http" };
        let default_port = if self.is_https { 443 } else { 80 };
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let path = if self.path_and_query.starts_with('/') {
            self.path_and_query.as_str()
        } else {
            "/"
        };
        if self.port == default_port {
            format!("{scheme}://{host_part}{path}")
        } else {
            format!("{scheme}://{host_part}:{}{path}", self.port)
        }
    }
}

/// Resolved target with a pinned IP address verified against [`HttpPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedHttpTarget {
    pub parsed: ParsedHttpUrl,
    pub pinned_ip: IpAddr,
}

fn ipv4_is_non_public(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        // RFC 6598 Carrier-Grade NAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // RFC 6890 IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // RFC 5737 documentation TEST-NET-1 192.0.2.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        // RFC 2544 benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // RFC 5737 documentation TEST-NET-2 198.51.100.0/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        // RFC 5737 documentation TEST-NET-3 203.0.113.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // Reserved / future use 240.0.0.0/4
        || o[0] >= 240
}

fn ipv6_is_non_public(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return ipv4_is_non_public(&v4);
    }
    // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 1 {
        return true;
    }
    // SIIT IPv4-translated ::ffff:0:0:0/96
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0 {
        return true;
    }
    // 6to4 2002::/16 with non-public embedded IPv4
    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        if ipv4_is_non_public(&embedded) {
            return true;
        }
    }
    // Teredo 2001::/32, RFC 3849 documentation 2001:db8::/32, and Discard-Only 100::/64
    if (seg[0] == 0x2001 && (seg[1] == 0 || seg[1] == 0x0db8))
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
    {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfe80
        // fec0::/10 deprecated site-local
        || (seg[0] & 0xffc0) == 0xfec0
        // fc00::/7 unique-local (includes AWS IMDSv2 fd00:ec2::254)
        || (seg[0] & 0xfe00) == 0xfc00
}

/// Returns `true` iff `ip` is a globally routable public IP address.
pub fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !ipv4_is_non_public(&v4),
        IpAddr::V6(v6) => !ipv6_is_non_public(&v6),
    }
}

/// Returns `true` iff `ip` is strictly a loopback address (`127.0.0.0/8` or `::1` or IPv4-mapped loopback).
pub fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .or_else(|| v6.to_ipv4())
                    .is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn ip_allowed_by_policy(ip: IpAddr, policy: HttpPolicy) -> bool {
    if ip_is_public(ip) {
        return true;
    }
    policy.allow_loopback && ip_is_loopback(ip)
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn parse_valid_port(port: &str) -> Option<u16> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p = port.parse::<u16>().ok()?;
    (p > 0).then_some(p)
}

/// Validates URL syntax, scheme, and literal host/IP against `policy` without performing DNS.
pub fn validate_url(url: &str, policy: HttpPolicy) -> io::Result<ParsedHttpUrl> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('\\')
    {
        return Err(invalid_input("invalid HTTP/HTTPS URL characters"));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(invalid_input(
            "URL must start with https:// (or http:// on local devnet)",
        ));
    };

    if rest.is_empty() {
        return Err(invalid_input("URL is missing a host"));
    }
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let tail = &rest[idx..];
            // Strip fragment if present.
            let clean_tail = tail.split('#').next().unwrap_or(tail);
            let p = if clean_tail.starts_with('/') {
                clean_tail.to_owned()
            } else if clean_tail.is_empty() {
                "/".to_owned()
            } else {
                format!("/{clean_tail}")
            };
            (&rest[..idx], p)
        }
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid_input(
            "URL authority is empty or contains forbidden userinfo",
        ));
    }

    let default_port = if is_https { 443 } else { 80 };
    if let Some(after_open) = authority.strip_prefix('[') {
        let (ip6_str, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| invalid_input("malformed IPv6 host in URL"))?;
        if ip6_str.is_empty() || ip6_str.contains('%') {
            return Err(invalid_input("invalid IPv6 host literal in URL"));
        }
        let port = if after_close.is_empty() {
            default_port
        } else {
            let p_str = after_close
                .strip_prefix(':')
                .ok_or_else(|| invalid_input("invalid port suffix after IPv6 host"))?;
            parse_valid_port(p_str).ok_or_else(|| invalid_input("invalid port number in URL"))?
        };
        let ip6 = ip6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid_input("invalid IPv6 address literal in URL"))?;
        let ip = IpAddr::V6(ip6);
        let is_lb = ip_is_loopback(ip);
        if !is_https && !(policy.allow_loopback && is_lb) {
            return Err(invalid_input(
                "cleartext http:// is forbidden for non-loopback or production URLs; use https://",
            ));
        }
        if !ip_allowed_by_policy(ip, policy) {
            return Err(invalid_input(format!(
                "refused non-public URL host [{ip6}] (SSRF protection)"
            )));
        }
        return Ok(ParsedHttpUrl {
            is_https,
            host: ip6.to_string(),
            port,
            path_and_query,
            is_loopback_literal: is_lb,
        });
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (
            h,
            parse_valid_port(p).ok_or_else(|| invalid_input("invalid port number in URL"))?,
        ),
        None => (authority, default_port),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(invalid_input("invalid host name in URL"));
    }
    let lower = host.to_ascii_lowercase();
    let is_localhost_name = lower == "localhost" || lower.ends_with(".localhost");
    if lower == "local"
        || lower.ends_with(".local")
        || lower == "internal"
        || lower.ends_with(".internal")
    {
        return Err(invalid_input(format!(
            "refused private/internal host `{lower}` (SSRF protection)"
        )));
    }

    if is_localhost_name {
        if !policy.allow_loopback {
            return Err(invalid_input(
                "refused loopback URL host (loopback SSRF protection; enable local devnet for local testing)",
            ));
        }
        return Ok(ParsedHttpUrl {
            is_https,
            host: lower,
            port,
            path_and_query,
            is_loopback_literal: true,
        });
    }

    // Numeric TLD implies an IPv4 literal — reject octal/hex/short-form IPv4 bypasses.
    let last_label = lower.rsplit('.').next().unwrap_or("");
    let looks_numeric_ip = last_label
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit());
    if looks_numeric_ip || lower.parse::<Ipv4Addr>().is_ok() {
        if lower
            .split('.')
            .any(|seg| seg.len() > 1 && seg.starts_with('0'))
        {
            return Err(invalid_input("refused non-canonical IPv4 literal in URL"));
        }
        let ip4 = lower
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid_input("refused malformed numeric IPv4 literal in URL"))?;
        let ip = IpAddr::V4(ip4);
        let is_lb = ip_is_loopback(ip);
        if !is_https && !(policy.allow_loopback && is_lb) {
            return Err(invalid_input(
                "cleartext http:// is forbidden; use https://",
            ));
        }
        if !ip_allowed_by_policy(ip, policy) {
            return Err(invalid_input(format!(
                "refused non-public URL host {ip4} (SSRF protection)"
            )));
        }
        return Ok(ParsedHttpUrl {
            is_https,
            host: ip4.to_string(),
            port,
            path_and_query,
            is_loopback_literal: is_lb,
        });
    }

    if !lower.contains('.') {
        return Err(invalid_input(format!(
            "refused unqualified host `{lower}` (SSRF protection)"
        )));
    }
    if !is_https {
        return Err(invalid_input(
            "cleartext http:// is forbidden for remote hosts; use https://",
        ));
    }
    Ok(ParsedHttpUrl {
        is_https,
        host: lower,
        port,
        path_and_query,
        is_loopback_literal: false,
    })
}

/// Validates `url` under [`HttpPolicy::for_active_network`] (syntax + literal IP/loopback policy).
pub fn require_safe_url(url: &str) -> io::Result<ParsedHttpUrl> {
    validate_url(url, HttpPolicy::for_active_network())
}

/// Pre-resolves `url`'s host using `resolver` and verifies **every** resolved IP against `policy`
/// so DNS rebinding cannot pivot a remote URL to loopback/private/metadata services.
pub fn resolve_and_pin_with<F>(
    url: &str,
    policy: HttpPolicy,
    resolver: F,
) -> io::Result<PinnedHttpTarget>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>>,
{
    let parsed = validate_url(url, policy)?;
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if !ip_allowed_by_policy(ip, policy) {
            return Err(invalid_input(format!(
                "refused non-public target IP {ip} (SSRF protection)"
            )));
        }
        if !parsed.is_https && !(policy.allow_loopback && ip_is_loopback(ip)) {
            return Err(invalid_input(
                "cleartext http:// requires loopback dev policy",
            ));
        }
        return Ok(PinnedHttpTarget {
            parsed,
            pinned_ip: ip,
        });
    }

    let addrs = resolver(&parsed.host, parsed.port).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("DNS resolution failed for {}: {e}", parsed.host),
        )
    })?;
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DNS returned no addresses for {}", parsed.host),
        ));
    }
    for sa in &addrs {
        let ip = sa.ip();
        if parsed.is_loopback_literal {
            if !ip_is_loopback(ip) || !policy.allow_loopback {
                return Err(invalid_input(format!(
                    "refused non-loopback address {ip} for loopback host {}",
                    parsed.host
                )));
            }
        } else if !ip_is_public(ip) {
            // Remote hostnames MUST NEVER resolve to loopback or private IPs, even when
            // `policy.allow_loopback` is enabled (prevents DNS-rebinding to localhost!).
            return Err(invalid_input(format!(
                "refused host {}: DNS resolved to non-public IP {ip} (SSRF/DNS-rebinding protection)",
                parsed.host
            )));
        }
    }
    if !parsed.is_https && !(policy.allow_loopback && ip_is_loopback(addrs[0].ip())) {
        return Err(invalid_input(
            "cleartext http:// is forbidden for non-loopback targets; use https://",
        ));
    }
    Ok(PinnedHttpTarget {
        parsed,
        pinned_ip: addrs[0].ip(),
    })
}

fn resolve_with_timeout<F>(timeout: Duration, resolver: F) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("xcr-wallet-dns".to_owned())
        .spawn(move || {
            let _ = tx.send(resolver());
        })
        .map_err(|e| io::Error::other(format!("failed spawning DNS worker thread: {e}")))?;
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("DNS resolution timed out after {}s", timeout.as_secs()),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "DNS worker thread exited before returning a result",
        )),
    }
}

fn system_dns_resolve_bounded(
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let host_owned = host.to_owned();
    let bounded = timeout
        .min(DNS_RESOLVE_TIMEOUT)
        .max(Duration::from_millis(50));
    resolve_with_timeout(bounded, move || {
        (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect)
    })
}

/// Validates SSRF policy, resolves & pins the target IP, and verifies that the remote HTTP/HTTPS
/// endpoint is reachable (and for `https://`, that the isolated OS TLS transport is available)
/// BEFORE committing an irreversible on-chain payment (`16 H-09`).
pub fn preflight_endpoint(
    url: &str,
    policy: HttpPolicy,
    timeout: Duration,
) -> io::Result<PinnedHttpTarget> {
    let target = resolve_and_pin_with(url, policy, |h, p| {
        system_dns_resolve_bounded(h, p, timeout)
    })?;
    if target.parsed.is_https {
        find_curl_binary()?;
    }
    let addr = SocketAddr::new(target.pinned_ip, target.parsed.port);
    let _stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "merchant endpoint {}:{} is unreachable before payment ({e})",
                target.parsed.host, target.parsed.port
            ),
        )
    })?;
    Ok(target)
}

/// Performs an HTTP or HTTPS request under [`HttpPolicy::for_active_network`] with default `256 KiB` cap.
pub fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    http_request_limited_with_policy(
        method,
        url,
        body,
        &[],
        MAX_HTTP_BODY,
        timeout,
        HttpPolicy::for_active_network(),
    )
}

/// Performs an HTTP or HTTPS request under [`HttpPolicy::for_active_network`] with an explicit byte cap.
pub fn http_request_limited(
    method: &str,
    url: &str,
    body: Option<&str>,
    max_body: usize,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    http_request_limited_with_policy(
        method,
        url,
        body,
        &[],
        max_body,
        timeout,
        HttpPolicy::for_active_network(),
    )
}

/// Performs an HTTP or HTTPS request with explicit `extra_headers`, byte cap, timeout, and [`HttpPolicy`].
pub fn http_request_limited_with_policy(
    method: &str,
    url: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    max_body: usize,
    timeout: Duration,
    policy: HttpPolicy,
) -> io::Result<(u16, String)> {
    let (status, _headers, body_text) = http_request_with_headers_and_policy(
        method,
        url,
        body,
        extra_headers,
        max_body,
        timeout,
        policy,
    )?;
    Ok((status, body_text))
}

/// HTTP response header `(name, value)` list.
pub type HttpHeaderList = Vec<(String, String)>;

/// HTTP response `(status_code, response_headers, body_text)`.
pub type HttpResponseWithHeaders = (u16, HttpHeaderList, String);

/// Returns `true` iff `b` is a valid RFC 7230 HTTP header token character (excludes whitespace,
/// control bytes, `:`, `@`, quotes, and delimiters).
#[inline]
fn is_http_header_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Strictly validates caller-supplied HTTP headers and optional request body against header
/// injection, `Host` override SSRF pivots, control characters (`\0`/`\r`/`\n`), leading/trailing
/// whitespace, and curl `@path` file-read directives.
pub(crate) fn validate_http_headers_and_body(
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> io::Result<()> {
    for (k, v) in extra_headers {
        if k.is_empty() || !k.bytes().all(is_http_header_name_byte) {
            return Err(invalid_input("invalid HTTP header name"));
        }
        if k.eq_ignore_ascii_case("host") {
            return Err(invalid_input(
                "overriding the HTTP Host header is forbidden",
            ));
        }
        if v.starts_with(char::is_whitespace)
            || v.ends_with(char::is_whitespace)
            || v.chars()
                .any(|c| c.is_control() || c == '\0' || c == '\r' || c == '\n' || c == '@')
        {
            return Err(invalid_input(
                "invalid HTTP header value (control characters, leading/trailing spaces, or `@` forbidden)",
            ));
        }
    }
    if let Some(b) = body
        && b.contains('\0')
    {
        return Err(invalid_input(
            "HTTP request body must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Performs an HTTP or HTTPS request returning `(status_code, response_headers, body_text)`
/// under explicit `extra_headers`, byte cap, timeout, and [`HttpPolicy`].
pub fn http_request_with_headers_and_policy(
    method: &str,
    url: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    max_body: usize,
    timeout: Duration,
    policy: HttpPolicy,
) -> io::Result<HttpResponseWithHeaders> {
    let method_clean = method.trim().to_ascii_uppercase();
    if !matches!(method_clean.as_str(), "GET" | "POST" | "PUT" | "HEAD") {
        return Err(invalid_input(format!("unsupported HTTP method `{method}`")));
    }
    validate_http_headers_and_body(extra_headers, body)?;
    let target = resolve_and_pin_with(url, policy, |h, p| {
        system_dns_resolve_bounded(h, p, timeout)
    })?;
    if target.parsed.is_https {
        https_via_isolated_curl(
            &method_clean,
            &target,
            body,
            extra_headers,
            max_body,
            timeout,
            policy,
        )
    } else {
        http_loopback_direct(
            &method_clean,
            &target,
            body,
            extra_headers,
            max_body,
            timeout,
        )
    }
}

/// Resolves the trusted absolute Windows inbox `curl.exe` path strictly inside
/// `%SystemRoot%\System32\curl.exe` (falling back to `C:\Windows\System32\curl.exe` when
/// `SystemRoot` is unset, relative, or contains traversal components), never falling back to CWD
/// or `PATH` lookup.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_curl_path_from_system_root(system_root: Option<&OsStr>) -> PathBuf {
    let base = system_root
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| {
            p.is_absolute()
                && !p.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
        })
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    base.join("System32").join("curl.exe")
}

fn find_curl_binary() -> io::Result<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<PathBuf> = vec![windows_curl_path_from_system_root(
        std::env::var_os("SystemRoot").as_deref(),
    )];
    #[cfg(not(windows))]
    let candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin/curl"),
        PathBuf::from("/usr/local/bin/curl"),
    ];

    for bin in candidates {
        if !bin.is_absolute() || !bin.is_file() {
            continue;
        }
        let mut cmd = Command::new(&bin);
        isolate_curl_env(&mut cmd);
        cmd.arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.status().is_ok_and(|s| s.success()) {
            return Ok(bin);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "system `curl` binary not found in trusted OS system path for isolated HTTPS transport",
    ))
}

fn format_curl_resolve_arg(host: &str, port: u16, ip: IpAddr) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match ip {
        IpAddr::V4(v4) => format!("{formatted_host}:{port}:{v4}"),
        IpAddr::V6(v6) => format!("{formatted_host}:{port}:[{v6}]"),
    }
}

/// Escapes a value for a curl `--config -` quoted string (`"` and `\` and control bytes).
fn curl_config_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Environment variables stripped from isolated `curl` child processes to prevent proxy
/// hijacking, TLS key logging (`SSLKEYLOGFILE`), custom CA injection, or config overrides.
pub(crate) const ISOLATED_CURL_STRIPPED_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "CURL_HOME",
    "CURL_CA_BUNDLE",
    "CURL_SSL_BACKEND",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SSLKEYLOGFILE",
    "SSL_CTX_KEYLOG_FILE",
    "XDG_CONFIG_HOME",
    "NETRC",
];

fn isolate_curl_env(cmd: &mut Command) {
    // Strip ambient proxy, TLS keylog, and curl-config environment variables so untrusted env
    // cannot divert HTTPS requests, log TLS session secrets, or disable TLS checks.
    for var in ISOLATED_CURL_STRIPPED_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Builds the curl `--config -` (`-K -`) stdin directives for secret headers and request bodies.
///
/// Always emits `data-raw = ` (NEVER `data-binary = `) so request bodies beginning with `@<path>`
/// are transmitted literally and can NEVER exfiltrate local files from disk.
pub(crate) fn build_curl_stdin_config(
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> String {
    let mut cfg = String::new();
    for (k, v) in extra_headers {
        cfg.push_str("header = ");
        cfg.push_str(&curl_config_quote(&format!("{k}: {v}")));
        cfg.push('\n');
    }
    if let Some(b) = body {
        let has_ct = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        if !has_ct {
            cfg.push_str("header = \"Content-Type: text/plain; charset=utf-8\"\n");
        }
        cfg.push_str("data-raw = ");
        cfg.push_str(&curl_config_quote(b));
        cfg.push('\n');
    }
    cfg
}

fn parse_http_headers(hdr_str: &str) -> Vec<(String, String)> {
    hdr_str
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let key = k.trim();
            if key.is_empty() {
                return None;
            }
            Some((key.to_owned(), v.trim().to_owned()))
        })
        .collect()
}

/// Splits raw `curl -i` output (potentially preceded by `HTTP/1.1 100 Continue` interim blocks)
/// into `(parsed_headers, body_bytes)`.
fn split_curl_headers_and_body(raw_resp: &[u8]) -> io::Result<(HttpHeaderList, &[u8])> {
    let mut slice = raw_resp;
    loop {
        let Some((hdr_end, sep_len)) = slice
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, 4usize))
            .or_else(|| slice.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete HTTPS response headers",
            ));
        };
        if hdr_end > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPS response headers exceed maximum size",
            ));
        }
        let hdr_str = std::str::from_utf8(&slice[..hdr_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTPS headers"))?;
        let status_line = hdr_str.lines().next().unwrap_or_default();
        let status_num = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let rest = &slice[hdr_end + sep_len..];
        if (100..200).contains(&status_num) && rest.starts_with(b"HTTP/") {
            slice = rest;
            continue;
        }
        return Ok((parse_http_headers(hdr_str), rest));
    }
}

/// Sentinel marker separating response body from the appended 3-digit HTTP status code emitted by
/// curl's `-w`.
const STATUS_MARKER: &[u8] = b"\n__XCR_HTTP_STATUS__:";

#[allow(clippy::too_many_arguments)]
fn https_via_isolated_curl(
    method: &str,
    target: &PinnedHttpTarget,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    max_body: usize,
    timeout: Duration,
    policy: HttpPolicy,
) -> io::Result<HttpResponseWithHeaders> {
    let curl = find_curl_binary()?;
    let secs = timeout.as_secs().max(1);
    let resolve_arg =
        format_curl_resolve_arg(&target.parsed.host, target.parsed.port, target.pinned_ip);
    let canonical_url = target.parsed.canonical_url();

    let mut cmd = Command::new(curl);
    isolate_curl_env(&mut cmd);
    // `-q` MUST be the very first argument so ~/.curlrc is completely ignored.
    cmd.args([
        "-q",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--max-redirs",
        "0",
        "--globoff",
        "-i",
        "-sS",
    ]);
    if policy.allow_insecure_loopback_tls
        && policy.allow_loopback
        && ip_is_loopback(target.pinned_ip)
    {
        cmd.arg("-k");
    }
    cmd.arg("--connect-timeout")
        .arg(secs.to_string())
        .arg("--max-time")
        .arg(secs.to_string())
        .arg("--resolve")
        .arg(&resolve_arg)
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n__XCR_HTTP_STATUS__:%{http_code}");

    // Pass headers AND/OR body strictly through `--config -` (`-K -`) stdin using `data-raw = `
    // so zero secret headers or bodies ever appear in process argv and `@path` bodies can NEVER
    // exfiltrate local files from disk!
    let stdin_payload: Option<xcr_secrets::ZeroizingBytes> =
        if !extra_headers.is_empty() || body.is_some() {
            cmd.arg("-K").arg("-");
            Some(xcr_secrets::ZeroizingBytes::new(
                build_curl_stdin_config(extra_headers, body).into_bytes(),
            ))
        } else {
            None
        };

    cmd.arg("--")
        .arg(&canonical_url)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::other(format!("failed to spawn isolated curl: {e}")))?;

    // Drain `stderr` concurrently in a bounded reader thread (retaining at most 4 KiB for error
    // diagnostics and discarding any excess to EOF) so a verbose `curl` can NEVER deadlock on a
    // full stderr OS pipe buffer while the parent reads `stdout`.
    const MAX_STDERR_CAPTURE_BYTES: usize = 4 * 1024;
    let stderr_handle = child.stderr.take().map(|mut se| {
        std::thread::spawn(move || {
            let mut captured = Vec::with_capacity(512);
            let mut buf = [0u8; 1024];
            loop {
                match se.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let rem = MAX_STDERR_CAPTURE_BYTES.saturating_sub(captured.len());
                        if rem > 0 {
                            captured.extend_from_slice(&buf[..n.min(rem)]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&captured).into_owned()
        })
    });

    // Write `-K -` stdin payload concurrently in a helper thread (and zeroize on drop) so large
    // bodies can never deadlock against `stdout`/`stderr`.
    let stdin_handle = match (stdin_payload, child.stdin.take()) {
        (Some(payload), Some(mut stdin)) => Some(std::thread::spawn(move || {
            let write_res = stdin.write_all(payload.as_slice());
            drop(payload);
            drop(stdin);
            write_res
        })),
        (Some(payload), None) => {
            drop(payload);
            None
        }
        (None, _) => None,
    };

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("curl had no stdout"))?;
    let deadline = Instant::now() + timeout + Duration::from_secs(2);
    let hard_cap = max_body
        .saturating_add(MAX_HTTP_HEADER_BYTES)
        .saturating_add(STATUS_MARKER.len() + 16);
    let mut raw = Vec::with_capacity(hard_cap.min(64 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    let mut read_err: Option<io::Error> = None;
    loop {
        if Instant::now() >= deadline {
            read_err = Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTPS request exceeded total deadline",
            ));
            break;
        }
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = hard_cap.saturating_add(1).saturating_sub(raw.len());
                let take = n.min(remaining);
                raw.extend_from_slice(&chunk[..take]);
                if raw.len() > hard_cap {
                    read_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTPS response body exceeds maximum of {max_body} bytes"),
                    ));
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    drop(stdout);
    if let Some(e) = read_err {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        return Err(e);
    }

    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTPS request exceeded total deadline waiting for curl exit",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    };

    let stdin_err = stdin_handle
        .and_then(|h| h.join().ok())
        .and_then(Result::err);
    let stderr_msg = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        let detail = stderr_msg.trim();
        return Err(io::Error::other(if detail.is_empty() {
            match stdin_err {
                Some(e) => format!("HTTPS transport failed ({status}; stdin: {e})"),
                None => format!("HTTPS transport failed ({status})"),
            }
        } else {
            format!("HTTPS transport failed: {detail}")
        }));
    }
    if let Some(e) = stdin_err {
        return Err(io::Error::other(format!(
            "failed writing HTTPS request body: {e}"
        )));
    }

    let marker_pos = raw
        .windows(STATUS_MARKER.len())
        .rposition(|w| w == STATUS_MARKER)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status marker"))?;
    let resp_bytes = &raw[..marker_pos];
    let (headers, body_bytes) = split_curl_headers_and_body(resp_bytes)?;
    if body_bytes.len() > max_body {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTPS response body exceeds maximum of {max_body} bytes"),
        ));
    }
    let code_str = std::str::from_utf8(&raw[marker_pos + STATUS_MARKER.len()..])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP status code"))?
        .trim();
    let code = code_str
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status code"))?;
    if code == 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "HTTPS endpoint returned no HTTP status",
        ));
    }
    let body_text = String::from_utf8(body_bytes.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTPS response body"))?;
    Ok((code, headers, body_text))
}

/// Direct loopback-only HTTP/1.1 client with strict total wall-clock deadline and byte-level
/// chunked transfer decoding (`M-05`).
fn http_loopback_direct(
    method: &str,
    target: &PinnedHttpTarget,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    max_body: usize,
    timeout: Duration,
) -> io::Result<HttpResponseWithHeaders> {
    let deadline = Instant::now() + timeout;
    let addr = SocketAddr::new(target.pinned_ip, target.parsed.port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;

    let remaining = || -> io::Result<Duration> {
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
    };

    let host_header = if target.parsed.host.contains(':') {
        format!("[{}]:{}", target.parsed.host, target.parsed.port)
    } else if target.parsed.port == 80 {
        target.parsed.host.clone()
    } else {
        format!("{}:{}", target.parsed.host, target.parsed.port)
    };
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n",
        target.parsed.path_and_query
    );
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        if !has_ct {
            req.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        }
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    let mut req_bytes = req.into_bytes();
    stream.set_write_timeout(Some(remaining()?))?;
    let write_res = stream.write_all(&req_bytes);
    xcr_crypto::zeroize_bytes(&mut req_bytes);
    write_res?;

    let cap = max_body.saturating_add(MAX_HTTP_HEADER_BYTES);
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.set_read_timeout(Some(remaining()?))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > cap {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTP response exceeds maximum of {max_body} bytes"),
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "incomplete HTTP headers"))?;
    let hdr_str = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
    let status_line = hdr_str.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status line"))?;
    let is_chunked = hdr_str.lines().skip(1).any(|line| {
        let Some((k, v)) = line.split_once(':') else {
            return false;
        };
        k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
    });
    let raw_body = &raw[hdr_end + 4..];
    let decoded = if is_chunked {
        dechunk_bytes(raw_body, max_body)?
    } else {
        if raw_body.len() > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP response body exceeds maximum of {max_body} bytes"),
            ));
        }
        raw_body.to_vec()
    };
    let headers = parse_http_headers(hdr_str);
    let text = String::from_utf8(decoded)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP response body"))?;
    Ok((status, headers, text))
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` strictly at the **byte** level before UTF-8
/// validation so multi-byte UTF-8 characters split across chunks never corrupt (`M-05`).
pub fn dechunk_bytes(raw: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed chunk header"))?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size"))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex chunk size"))?;
        pos = pos
            .checked_add(rel_crlf)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk offset overflow"))?;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunked HTTP body exceeds maximum of {max_bytes} bytes"),
            ));
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        if end.saturating_add(2) > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated HTTP chunk body",
            ));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing terminating zero-length HTTP chunk",
    ))
}

// ============================================================================================== //
// HTTP 402 (`XCR-402`) Micropayment Client Helpers                                               //
// ============================================================================================== //

/// Result returned by [`pay_http402_resource`] after fetching an `HTTP 402` challenge, settling
/// the payment on Credits, and retrying the request with `Authorization: XCR-402 ...`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http402PaidResource {
    pub challenge: Http402Challenge,
    pub tx_id: Hash32,
    pub status: u16,
    pub body: String,
}

fn json_extract_string(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn json_extract_u128(body: &str, key: &str) -> Option<u128> {
    let needle = format!("\"{key}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start().strip_prefix(':')?.trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        return quoted[..end].trim().parse::<u128>().ok();
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u128>().ok()
}

/// Parses an [`Http402Challenge`] from an HTTP `402 Payment Required` response, preferring the
/// `WWW-Authenticate: XCR-402 ...` header and falling back to the canonical JSON body format.
pub fn parse_http402_challenge_from_response(
    headers: &[(String, String)],
    body: &str,
) -> io::Result<Http402Challenge> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("www-authenticate")
            && let Some(ch) = Http402Challenge::parse_header(v)
        {
            return Ok(ch);
        }
    }
    let challenge_id = json_extract_string(body, "challenge_id");
    let resource = json_extract_string(body, "resource");
    let recipient = json_extract_string(body, "recipient");
    let amount_bits = json_extract_u128(body, "amount_bits");
    let network = json_extract_string(body, "network").unwrap_or_default();
    let expires_unix = json_extract_u128(body, "expires_unix").and_then(|v| u64::try_from(v).ok());
    let mac_hex = json_extract_string(body, "mac");
    if let (
        Some(challenge_id),
        Some(resource),
        Some(recipient),
        Some(amount_bits),
        Some(expires_unix),
        Some(mac_hex),
    ) = (
        challenge_id,
        resource,
        recipient,
        amount_bits,
        expires_unix,
        mac_hex,
    ) && !challenge_id.is_empty()
        && !recipient.is_empty()
        && amount_bits > 0
        && mac_hex.len() == 64
    {
        return Ok(Http402Challenge {
            challenge_id,
            resource,
            recipient,
            amount: Amount::from_bits(amount_bits),
            network,
            expires_unix,
            mac_hex,
        });
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP 402 response did not contain a valid XCR-402 challenge header or JSON body",
    ))
}

fn http402_network_matches(network_field: &str, active_network: NetworkProfile) -> bool {
    let trimmed = network_field.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        // `S1-14`: Never allow an omitted/empty `network` field on Mainnet so a Testnet/Devnet
        // HTTP-402 server omitting `network` can NEVER trick a Mainnet wallet into spending real XCR.
        return active_network != NetworkProfile::Mainnet;
    }
    let active_chain = active_network.chain_domain().chain_id.to_ascii_lowercase();
    if trimmed == active_chain {
        return true;
    }
    match active_network {
        NetworkProfile::Mainnet => matches!(trimmed.as_str(), "mainnet" | "xcr-mainnet-2027"),
        NetworkProfile::TestnetBeta => matches!(
            trimmed.as_str(),
            "testnet" | "testnet-beta" | "xcr-testnet-beta-2027"
        ),
        NetworkProfile::LocalDevnet => {
            matches!(trimmed.as_str(), "devnet" | "local-devnet" | "practice")
        }
    }
}

fn http402_network_matches_active(network_field: &str) -> bool {
    http402_network_matches(network_field, crate::cli_network())
}

/// Fetches an `HTTP 402 Payment Required` [`Http402Challenge`] from `url` under the active
/// network's SSRF/TLS [`HttpPolicy`].
pub fn fetch_http402_challenge(url: &str, timeout: Duration) -> io::Result<Http402Challenge> {
    fetch_http402_challenge_with_policy(url, timeout, HttpPolicy::for_active_network())
}

/// Policy-explicit variant of [`fetch_http402_challenge`].
pub fn fetch_http402_challenge_with_policy(
    url: &str,
    timeout: Duration,
    policy: HttpPolicy,
) -> io::Result<Http402Challenge> {
    let (status, headers, body) = http_request_with_headers_and_policy(
        "GET",
        url,
        None,
        &[],
        MAX_HTTP_BODY,
        timeout,
        policy,
    )?;
    if status != 402 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected HTTP 402 Payment Required from {url}, got HTTP {status}"),
        ));
    }
    parse_http402_challenge_from_response(&headers, &body)
}

/// Fetches an `HTTP 402` challenge from `url`, validates expiry, network, and optional
/// `max_amount` ceiling, settles the Credits payment on `node_addr` with memo `challenge_id`,
/// and retries `GET url` with `Authorization: XCR-402 ...`.
pub fn pay_http402_resource(
    wallet_path: &WalletFile,
    url: &str,
    max_amount: Option<Amount>,
    node_addr: SocketAddr,
    timeout: Duration,
) -> io::Result<Http402PaidResource> {
    pay_http402_resource_with_policy(
        wallet_path,
        url,
        max_amount,
        node_addr,
        timeout,
        HttpPolicy::for_active_network(),
    )
}

/// Policy-explicit variant of [`pay_http402_resource`].
pub fn pay_http402_resource_with_policy(
    wallet_path: &WalletFile,
    url: &str,
    max_amount: Option<Amount>,
    node_addr: SocketAddr,
    timeout: Duration,
    policy: HttpPolicy,
) -> io::Result<Http402PaidResource> {
    let challenge = fetch_http402_challenge_with_policy(url, timeout, policy)?;
    if challenge.amount.is_zero() {
        return Err(invalid_input("HTTP 402 challenge requested zero amount"));
    }
    if !http402_network_matches_active(&challenge.network) {
        return Err(invalid_input(format!(
            "HTTP 402 challenge targets network `{}`, which does not match active chain `{}`",
            challenge.network,
            crate::cli_chain().chain_id
        )));
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if challenge.expires_unix != 0 && now_unix > challenge.expires_unix {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "HTTP 402 challenge `{}` expired at unix {}",
                challenge.challenge_id, challenge.expires_unix
            ),
        ));
    }
    if let Some(cap) = max_amount
        && challenge.amount > cap
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "HTTP 402 challenge amount {} exceeds caller cap {}",
                challenge.amount.format_symbolic(),
                cap.format_symbolic()
            ),
        ));
    }

    // `RB2-L03`: Validate the follow-up `Authorization` header BEFORE sending the irreversible
    // on-chain Credits payment so malformed server challenges containing `@`, CR/LF, control
    // bytes, or outer whitespace fail closed before any funds leave the wallet.
    let preview_auth = Http402Credential {
        challenge_id: challenge.challenge_id.clone(),
        tx_id: Hash32::ZERO.to_hex(),
        paid_bits: challenge.amount.bits(),
        resource: challenge.resource.clone(),
        expires_unix: challenge.expires_unix,
        mac_hex: challenge.mac_hex.clone(),
    }
    .to_authorization_header();
    validate_http_headers_and_body(&[("Authorization", preview_auth.as_str())], None)?;

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let resp = crate::transfers::cli_send_compact_fast_payment_with_memo(
        wallet_path,
        challenge.recipient.as_bytes(),
        challenge.amount,
        fee,
        &challenge.challenge_id,
        node_addr,
    )?;
    let tx_id = match resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        } => tx_id,
        NodeRpcResponse::FastPayReceipt { message, .. } => {
            return Err(io::Error::other(format!(
                "HTTP 402 payment rejected by node: {message}"
            )));
        }
        NodeRpcResponse::Error(msg) => {
            return Err(io::Error::other(format!(
                "HTTP 402 payment RPC error: {msg}"
            )));
        }
        other => {
            return Err(io::Error::other(format!(
                "unexpected RPC reply while paying HTTP 402 challenge: {other:?}"
            )));
        }
    };

    let cred = Http402Credential {
        challenge_id: challenge.challenge_id.clone(),
        tx_id: tx_id.to_hex(),
        paid_bits: challenge.amount.bits(),
        resource: challenge.resource.clone(),
        expires_unix: challenge.expires_unix,
        mac_hex: challenge.mac_hex.clone(),
    };
    let auth_header = cred.to_authorization_header();
    let (status, _headers, body) = http_request_with_headers_and_policy(
        "GET",
        url,
        None,
        &[("Authorization", auth_header.as_str())],
        MAX_HTTP_BODY,
        timeout,
        policy,
    )?;
    Ok(Http402PaidResource {
        challenge,
        tx_id,
        status,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn ssrf_policy_blocks_loopback_private_metadata_and_dns_rebinding_by_default() {
        let strict = HttpPolicy::remote_only();
        // Public HTTPS passes syntax check.
        assert!(validate_url("https://shop.example/api/receipt", strict).is_ok());

        // Cleartext remote HTTP refused.
        assert!(validate_url("http://shop.example/api/receipt", strict).is_err());

        // Loopback SSRF refused under default remote-only policy (16 H-09).
        assert!(validate_url("http://127.0.0.1:8080/admin", strict).is_err());
        assert!(validate_url("https://127.0.0.1:8080/admin", strict).is_err());
        assert!(validate_url("http://localhost:9400/", strict).is_err());
        assert!(validate_url("http://[::1]:8080/", strict).is_err());

        // Cloud metadata, RFC 1918 private, CGNAT, RFC 5737 docs, site-local, IPv6 doc, NAT64, ULA all refused.
        for bad in [
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/router",
            "https://100.64.0.1/cgnat",
            "https://192.0.2.1/rfc5737-test-net-1",
            "https://198.51.100.1/rfc5737-test-net-2",
            "https://203.0.113.1/rfc5737-test-net-3",
            "https://[fe80::1]/link-local",
            "https://[fec0::1]/site-local",
            "https://[2001:db8::1]/ipv6-doc",
            "https://[fd00:ec2::254]/imds",
            "https://[64:ff9b::127.0.0.1]/nat64",
            "https://[::ffff:127.0.0.1]/mapped",
            "https://0177.0.0.1/octal",
            "https://user:pass@shop.example/receipt",
            "https://service.internal/api",
        ] {
            assert!(
                validate_url(bad, strict).is_err(),
                "expected SSRF rejection for {bad}"
            );
        }

        // DNS rebinding to loopback or metadata is blocked EVEN when `allow_loopback` is true!
        let rebind_lb = resolve_and_pin_with(
            "https://evil-rebind.example/receipt",
            HttpPolicy::allow_loopback(),
            |_, port| Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]),
        );
        assert!(rebind_lb.is_err());

        let rebind_meta =
            resolve_and_pin_with("https://evil-meta.example/receipt", strict, |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    port,
                )])
            });
        assert!(rebind_meta.is_err());

        // Explicit loopback IS allowed under `HttpPolicy::allow_loopback()`.
        assert!(
            validate_url(
                "http://127.0.0.1:8080/api/receipt",
                HttpPolicy::allow_loopback()
            )
            .is_ok()
        );
        assert!(validate_url("http://10.0.0.1/api/receipt", HttpPolicy::allow_loopback()).is_err());
    }

    #[test]
    fn byte_level_dechunk_preserves_multibyte_utf8_split_across_chunks() {
        // '€' is 3 UTF-8 bytes: E2 82 AC. Split across 2 chunks!
        let mut raw = Vec::new();
        raw.extend_from_slice(b"2\r\n");
        raw.extend_from_slice(&[0xE2, 0x82]);
        raw.extend_from_slice(b"\r\n1\r\n");
        raw.extend_from_slice(&[0xAC]);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let decoded = dechunk_bytes(&raw, 64).unwrap();
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), "€");
    }

    #[test]
    fn loopback_http_direct_enforces_chunked_decoding_and_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf);
            let mut resp = Vec::new();
            resp.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            resp.extend_from_slice(b"2\r\n");
            resp.extend_from_slice(&[0xE2, 0x82]);
            resp.extend_from_slice(b"\r\n1\r\n");
            resp.extend_from_slice(&[0xAC]);
            resp.extend_from_slice(b"\r\n0\r\n\r\n");
            let _ = s.write_all(&resp);
        });
        let url = format!("http://{addr}/chunked");
        let (code, body) = http_request_limited_with_policy(
            "GET",
            &url,
            None,
            &[],
            1024,
            Duration::from_secs(3),
            HttpPolicy::allow_loopback(),
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, "€");
        srv.join().unwrap();
    }

    #[test]
    fn curl_stdin_config_uses_data_raw_blocking_at_file_exfiltration() {
        for malicious in ["@/etc/passwd", r"@C:\secret.txt", r"@\\server\share\key"] {
            let cfg =
                build_curl_stdin_config(&[("Grpc-Metadata-macaroon", "deadbeef")], Some(malicious));
            assert!(
                cfg.contains("data-raw = "),
                "curl config must use data-raw for body `{malicious}`: {cfg}"
            );
            assert!(
                !cfg.contains("data-binary = "),
                "curl config MUST NEVER emit data-binary (allows @file exfiltration): {cfg}"
            );
        }
    }

    #[test]
    fn windows_curl_path_never_uses_bare_relative_binary() {
        let from_env = windows_curl_path_from_system_root(Some(OsStr::new(r"D:\WinOS")));
        assert_eq!(from_env, PathBuf::from(r"D:\WinOS\System32\curl.exe"));

        let fallback = windows_curl_path_from_system_root(None);
        assert_eq!(fallback, PathBuf::from(r"C:\Windows\System32\curl.exe"));

        let empty_env = windows_curl_path_from_system_root(Some(OsStr::new("")));
        assert_eq!(empty_env, PathBuf::from(r"C:\Windows\System32\curl.exe"));

        // Relative or traversal-tainted `SystemRoot` MUST NEVER resolve relative to CWD!
        let relative_env = windows_curl_path_from_system_root(Some(OsStr::new(r".\hijack")));
        assert_eq!(relative_env, PathBuf::from(r"C:\Windows\System32\curl.exe"));
        let traversal_env =
            windows_curl_path_from_system_root(Some(OsStr::new(r"C:\Windows\..\Temp")));
        assert_eq!(
            traversal_env,
            PathBuf::from(r"C:\Windows\System32\curl.exe")
        );
    }

    #[test]
    fn header_injection_host_override_at_values_and_sslkeylogfile_are_blocked() {
        // Valid headers pass.
        assert!(
            validate_http_headers_and_body(
                &[
                    ("Grpc-Metadata-macaroon", "deadbeef0102"),
                    ("Content-Type", "application/json"),
                ],
                Some(r#"{"ok":true}"#),
            )
            .is_ok()
        );

        // `Host` header override MUST be rejected (case-insensitively).
        for host_name in ["Host", "host", "HOST", "HoSt"] {
            assert!(
                validate_http_headers_and_body(&[(host_name, "evil.example")], None).is_err(),
                "Host override `{host_name}` must be refused"
            );
        }

        // Control chars (`\r`, `\n`, `\0`), `@file`, leading/trailing spaces, and bad header names refused.
        for (k, v) in [
            ("X-Test", "@/etc/passwd"),
            ("X-Test", "val\r\nInjected: yes"),
            ("X-Test", "val\nInjected: yes"),
            ("X-Test", "val\0null"),
            ("X-Test", " leading-space"),
            ("X-Test", "trailing-space "),
            ("X-Test", "ctrl\x07bell"),
            (" Leading-Name", "ok"),
            ("@HeaderFile", "ok"),
            ("Bad:Name", "ok"),
            ("", "ok"),
        ] {
            assert!(
                validate_http_headers_and_body(&[(k, v)], None).is_err(),
                "expected rejection for header ({k:?}, {v:?})"
            );
        }

        // Body with NUL byte refused.
        assert!(validate_http_headers_and_body(&[], Some("bad\0body")).is_err());

        // `SSLKEYLOGFILE` and proxy vars MUST be in the curl stripped env list.
        assert!(ISOLATED_CURL_STRIPPED_ENV_VARS.contains(&"SSLKEYLOGFILE"));
        assert!(ISOLATED_CURL_STRIPPED_ENV_VARS.contains(&"HTTPS_PROXY"));
        assert!(ISOLATED_CURL_STRIPPED_ENV_VARS.contains(&"ALL_PROXY"));

        // Site-local IPv6 `fec0::1` and `fec0::/10` strictly rejected by SSRF guard.
        for site_local in [
            "https://[fec0::1]/secret",
            "https://[feff::abcd]/secret",
            "https://[fec0::1]:8443/api",
        ] {
            assert!(
                validate_url(site_local, HttpPolicy::allow_loopback()).is_err(),
                "site-local IPv6 {site_local} must be rejected even with allow_loopback"
            );
        }
    }

    #[test]
    fn dns_resolve_timeout_aborts_hung_resolver_promptly() {
        let started = Instant::now();
        let err = resolve_with_timeout(Duration::from_millis(80), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(Vec::new())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded DNS timeout must return promptly instead of hanging"
        );
    }

    #[test]
    fn http402_fetch_pay_and_unlock_roundtrip_over_loopback() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_contracts::gateway_interop::{
            format_http402_challenge_id, http402_challenge_mac, verify_http402_challenge_mac,
        };
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

        let dir = std::env::temp_dir().join(format!(
            "xcr_http402_test_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet_path = WalletFile::new(dir.join("payer.wallet"));
        let payer_seed = xcr_sdk::new_master_seed();
        crate::wallet_file::save_wallet_seed(&wallet_path, &payer_seed).unwrap();
        let merchant_meta = xcr_sdk::stealth_keypair(&[0x55; 32]).meta_address();
        let merchant_uri = merchant_meta.to_uri();

        let mut ep = DatagramEndpoint::bind_loopback(0xc812, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let rpc_srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(0),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: xcr_primitives::Address::ZERO,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(1_000).unwrap(),
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 42,
                            fee_worker: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "settled".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC in http402 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let secret = [0x99u8; 32];
        let challenge_id = format_http402_challenge_id(&[0x12; 16]);
        let amount = Amount::from_bits(50_000);
        let expires_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let network = crate::cli_chain().chain_id.to_owned();
        let mac_hex = http402_challenge_mac(
            &secret,
            &challenge_id,
            "/v1/article",
            &merchant_uri,
            amount.bits(),
            &network,
            expires_unix,
        );
        let challenge = Http402Challenge {
            challenge_id: challenge_id.clone(),
            resource: "/v1/article".to_owned(),
            recipient: merchant_uri.clone(),
            amount,
            network: network.clone(),
            expires_unix,
            mac_hex: mac_hex.clone(),
        };
        let www_auth = challenge.to_www_authenticate_header();
        let json_402 = challenge.to_json_body();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = listener.local_addr().unwrap();
        let http_srv = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s1.read(&mut buf);
            let resp402 = format!(
                "HTTP/1.1 402 Payment Required\r\nWWW-Authenticate: {www_auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_402}",
                json_402.len()
            );
            let _ = s1.write_all(resp402.as_bytes());
            drop(s1);

            let (mut s2, _) = listener.accept().unwrap();
            let n = s2.read(&mut buf).unwrap();
            let req_text = std::str::from_utf8(&buf[..n]).unwrap();
            let auth_line = req_text
                .lines()
                .find_map(|l| {
                    l.strip_prefix("Authorization:")
                        .or_else(|| l.strip_prefix("authorization:"))
                })
                .expect("Authorization header must be sent");
            let cred = Http402Credential::parse_header(auth_line.trim()).unwrap();
            assert_eq!(cred.challenge_id, challenge_id);
            assert_eq!(cred.paid_bits, amount.bits());
            assert!(verify_http402_challenge_mac(
                &secret,
                &cred.challenge_id,
                &cred.resource,
                &merchant_uri,
                cred.paid_bits,
                &network,
                cred.expires_unix,
                &cred.mac_hex,
            ));
            let ok_body = r#"{"unlocked":true,"data":"paid-content"}"#;
            let resp200 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_body}",
                ok_body.len()
            );
            let _ = s2.write_all(resp200.as_bytes());
        });

        let url = format!("http://{http_addr}/v1/article");
        let paid = pay_http402_resource_with_policy(
            &wallet_path,
            &url,
            Some(Amount::from_credits(1).unwrap()),
            node_addr,
            Duration::from_secs(5),
            HttpPolicy::allow_loopback(),
        )
        .unwrap();
        assert_eq!(paid.status, 200);
        assert_eq!(paid.body, r#"{"unlocked":true,"data":"paid-content"}"#);
        assert_eq!(paid.challenge.amount, amount);
        assert_ne!(paid.tx_id, Hash32::ZERO);

        stop.store(true, Ordering::Relaxed);
        http_srv.join().unwrap();
        rpc_srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_l03_http402_validates_authorization_header_before_spending_credits() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expires_unix = now_unix + 300;
        let merchant_seed = [0x91u8; 32];
        let merchant_uri = xcr_sdk::stealth_keypair(&merchant_seed)
            .meta_address()
            .to_uri();
        let network = crate::cli_chain().chain_id;
        // Malicious resource containing `@` which `validate_http_headers_and_body` forbids on the
        // follow-up `Authorization` header: must fail BEFORE touching wallet or sending RPC!
        let bad_resource = "/api/@etc/passwd";
        let mac_hex = "a".repeat(64);
        let json_402 = format!(
            "{{\"challenge_id\":\"chg-rb2-l03\",\"resource\":\"{bad_resource}\",\"recipient\":\"{merchant_uri}\",\"amount_bits\":100000,\"network\":\"{network}\",\"expires_unix\":{expires_unix},\"mac\":\"{mac_hex}\"}}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_addr = listener.local_addr().unwrap();
        let http_srv = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s1.read(&mut buf);
            let resp402 = format!(
                "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_402}",
                json_402.len()
            );
            let _ = s1.write_all(resp402.as_bytes());
        });

        // Nonexistent wallet + closed UDP port: if payment were attempted first, we'd get NotFound
        // or TimedOut; pre-validation MUST fail immediately with `InvalidInput`!
        let nonexistent_wallet =
            WalletFile::new(std::path::Path::new("nonexistent-rb2-l03.wallet"));
        let err = pay_http402_resource_with_policy(
            &nonexistent_wallet,
            &format!("http://{http_addr}/v1/paid"),
            Some(Amount::from_credits(1).unwrap()),
            "127.0.0.1:9".parse().unwrap(),
            Duration::from_secs(3),
            HttpPolicy::allow_loopback(),
        )
        .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "RB2-L03: invalid follow-up Authorization header must fail closed BEFORE spending Credits, got: {err}"
        );
        http_srv.join().unwrap();
    }

    #[test]
    fn s1_14_canonical_url_reconstructs_normalized_components_without_raw_ambiguities() {
        let strict = HttpPolicy::remote_only();
        // Trims whitespace, lowercases host, omits default :443, strips #fragment, keeps query.
        let p1 = validate_url(
            "  https://SHOP.Example:443/api/pay?a=1&b=2#ignored  ",
            strict,
        )
        .unwrap();
        assert_eq!(p1.canonical_url(), "https://shop.example/api/pay?a=1&b=2");

        // Preserves explicit non-default port and normalizes missing leading slash before query.
        let p2 = validate_url("https://API.Credits.Org:8443?x=42#top", strict).unwrap();
        assert_eq!(p2.canonical_url(), "https://api.credits.org:8443/?x=42");

        // Brackets canonicalized IPv6 literals for both default and explicit ports.
        let p3 = validate_url(
            "https://[2606:2800:0220:0001:0248:1893:25c8:1946]:8443/v1/item",
            strict,
        )
        .unwrap();
        assert_eq!(
            p3.canonical_url(),
            "https://[2606:2800:220:1:248:1893:25c8:1946]:8443/v1/item"
        );
        let p4 = validate_url(
            "https://[2606:2800:0220:0001:0248:1893:25c8:1946]/v1/item",
            strict,
        )
        .unwrap();
        assert_eq!(
            p4.canonical_url(),
            "https://[2606:2800:220:1:248:1893:25c8:1946]/v1/item"
        );

        // Explicit loopback HTTP normalizes default :80 vs custom :8080 cleanly.
        let lb = HttpPolicy::allow_loopback();
        let p5 = validate_url("http://LOCALHOST:80/status", lb).unwrap();
        assert_eq!(p5.canonical_url(), "http://localhost/status");
        let p6 = validate_url("http://127.0.0.1:8080/status", lb).unwrap();
        assert_eq!(p6.canonical_url(), "http://127.0.0.1:8080/status");
    }

    #[test]
    fn s1_14_http402_empty_network_rejected_on_mainnet_and_mismatches_fail_closed() {
        // On Mainnet, omitted / whitespace-only network MUST be rejected!
        assert!(!http402_network_matches("", NetworkProfile::Mainnet));
        assert!(!http402_network_matches("   ", NetworkProfile::Mainnet));
        assert!(!http402_network_matches("testnet", NetworkProfile::Mainnet));
        assert!(!http402_network_matches(
            "xcr-testnet-beta-2027",
            NetworkProfile::Mainnet
        ));
        assert!(!http402_network_matches("devnet", NetworkProfile::Mainnet));
        assert!(http402_network_matches("mainnet", NetworkProfile::Mainnet));
        assert!(http402_network_matches(
            "xcr-mainnet-2027",
            NetworkProfile::Mainnet
        ));
        assert!(http402_network_matches(
            "  XCR-MAINNET-2027  ",
            NetworkProfile::Mainnet
        ));

        // On TestnetBeta & LocalDevnet, omitted network remains accepted while explicit Mainnet
        // challenges are still rejected.
        assert!(http402_network_matches("", NetworkProfile::TestnetBeta));
        assert!(http402_network_matches("", NetworkProfile::LocalDevnet));
        assert!(!http402_network_matches(
            "mainnet",
            NetworkProfile::TestnetBeta
        ));
        assert!(!http402_network_matches(
            "mainnet",
            NetworkProfile::LocalDevnet
        ));
        assert!(http402_network_matches(
            "testnet",
            NetworkProfile::TestnetBeta
        ));
        assert!(http402_network_matches(
            "devnet",
            NetworkProfile::LocalDevnet
        ));
    }
}
