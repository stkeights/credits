// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency, strictly allowlisted HTTPS client for fetching Credits' public
//! network status summary (`https://xcr-credits.net/status/summary.json`) and
//! public explorer metrics (`https://live.xcr-credits.net/api/explorer`).
//!
//! Security & privacy invariants:
//! - Allowlisted hosts ONLY (`xcr-credits.net`, `live.xcr-credits.net`).
//! - Pre-resolves DNS and rejects every loopback, private, link-local, CGNAT, NAT64, ULA,
//!   or metadata IP before pinning the verified IP via `--resolve host:port:ip`.
//! - Hard 6-second wall-clock timeout and 2 MiB streaming body cap.
//! - Zero wallet addresses, handles, peer IDs, or address-book data ever sent in URLs or headers.

#[cfg(windows)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::{Component, PathBuf, Prefix};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::domain::status_feed::{ExplorerNetworkSummary, NetworkStatusFeed};

/// Canonical public status feed URL.
pub const STATUS_SUMMARY_URL: &str = "https://xcr-credits.net/status/summary.json";

/// Canonical public gateway explorer summary URL.
pub const EXPLORER_SUMMARY_URL: &str = "https://live.xcr-credits.net/api/explorer";

/// Allowlisted HTTPS hostnames for public status & explorer polling.
pub const ALLOWED_PUBLIC_HOSTS: [&str; 2] = ["xcr-credits.net", "live.xcr-credits.net"];

/// Maximum HTTP response body accepted (`2 MiB`).
pub const MAX_FEED_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Strict wall-clock timeout per fetch (`6 seconds`).
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(6);
const CURL_MAX_TIME_SECS: &str = "6";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Fetches and decodes `https://xcr-credits.net/status/summary.json`.
pub fn fetch_network_status() -> Result<NetworkStatusFeed, String> {
    let body = fetch_allowlisted_https_utf8(STATUS_SUMMARY_URL)?;
    NetworkStatusFeed::parse_json(&body)
}

/// Fetches and decodes `https://live.xcr-credits.net/api/explorer`.
pub fn fetch_explorer_summary() -> Result<ExplorerNetworkSummary, String> {
    let body = fetch_allowlisted_https_utf8(EXPLORER_SUMMARY_URL)?;
    ExplorerNetworkSummary::parse_json(&body)
}

/// Validates that `url` targets an allowlisted `https://` Credits public endpoint and returns
/// `(host, port)`.
pub fn validate_allowlisted_https_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Only https:// URLs are permitted for public status feeds.".to_owned())?;
    if rest.is_empty()
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || rest.contains('\\')
    {
        return Err("Malformed status feed URL.".to_owned());
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid URL authority.".to_owned());
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p_str)) => {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| "Invalid port in status feed URL.".to_owned())?;
            if p != 443 {
                return Err("Only HTTPS port 443 is permitted for status feeds.".to_owned());
            }
            (h, p)
        }
        None => (authority, 443),
    };
    let lower = host.to_ascii_lowercase();
    if !ALLOWED_PUBLIC_HOSTS.contains(&lower.as_str()) {
        return Err(format!(
            "Refusing non-allowlisted status feed host '{lower}'."
        ));
    }
    Ok((lower, port))
}

fn fetch_allowlisted_https_utf8(url: &str) -> Result<String, String> {
    let (host, port) = validate_allowlisted_https_url(url)?;
    let pinned_ip = resolve_and_verify_public_ip(&host, port)?;
    let resolve_arg = format_curl_resolve_arg(&host, port, pinned_ip);
    let curl = default_curl_program();
    if !Path::new(&curl).is_absolute() {
        return Err("Refusing non-absolute curl binary path.".to_owned());
    }

    let started = Instant::now();
    let mut cmd = Command::new(&curl);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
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
        "-fsS",
        "--connect-timeout",
        "4",
        "--max-time",
        CURL_MAX_TIME_SECS,
        "-H",
        "Accept: application/json",
        "-A",
        "xcr-desktop/0.5",
        "--resolve",
    ])
    .arg(&resolve_arg)
    .arg("--")
    .arg(url)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Could not launch system HTTPS client: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "System HTTPS client had no stdout pipe.".to_owned())?;

    let mut bytes = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 8192];
    loop {
        if started.elapsed() >= FETCH_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("HTTPS request timed out after 6s.".to_owned());
        }
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len().saturating_add(n) > MAX_FEED_BODY_BYTES {
                    drop(stdout);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("HTTPS response exceeded 2 MiB safety cap.".to_owned());
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed reading HTTPS response: {e}"));
            }
        }
    }
    drop(stdout);
    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for system HTTPS client: {e}"))?;
    if !status.success() {
        return Err(format!("HTTPS fetch failed ({status})."));
    }

    String::from_utf8(bytes).map_err(|_| "HTTPS response was not valid UTF-8.".to_owned())
}

fn resolve_and_verify_public_ip(host: &str, port: u16) -> Result<IpAddr, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {host}."));
    }
    for sa in &addrs {
        if !ip_is_public(sa.ip()) {
            return Err(format!(
                "Refusing non-public IP {} resolved for {host}.",
                sa.ip()
            ));
        }
    }
    Ok(addrs[0].ip())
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
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240
}

fn ipv6_is_non_public(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_is_non_public(&v4);
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 1 {
        return true;
    }
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0 {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] & 0xfe00) == 0xfc00
}

fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !ipv4_is_non_public(&v4),
        IpAddr::V6(v6) => !ipv6_is_non_public(&v6),
    }
}

fn format_curl_resolve_arg(host: &str, port: u16, ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{host}:{port}:{v4}"),
        IpAddr::V6(v6) => format!("{host}:{port}:[{v6}]"),
    }
}

#[cfg(windows)]
fn is_trusted_windows_system_root(p: &Path) -> bool {
    if let Some(s) = p.to_str()
        && ((s.starts_with(r"\\") && !s.starts_with(r"\\?\")) || s.starts_with("//"))
    {
        return false;
    }
    if p.components().any(|c| match c {
        Component::ParentDir | Component::CurDir => true,
        Component::Normal(seg) => seg == "." || seg == "..",
        _ => false,
    }) {
        return false;
    }
    p.is_absolute()
        && matches!(
            p.components().next(),
            Some(Component::Prefix(pr))
                if matches!(pr.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        )
}

#[cfg(windows)]
fn windows_curl_path(system_root: Option<&OsStr>) -> PathBuf {
    let base = system_root
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_trusted_windows_system_root(p))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    base.join("System32").join("curl.exe")
}

fn default_curl_program() -> OsString {
    #[cfg(windows)]
    {
        windows_curl_path(std::env::var_os("SystemRoot").as_deref()).into_os_string()
    }
    #[cfg(not(windows))]
    {
        for candidate in ["/usr/bin/curl", "/usr/local/bin/curl"] {
            if Path::new(candidate).is_file() {
                return OsString::from(candidate);
            }
        }
        OsString::from("/usr/bin/curl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_permits_only_official_credits_https_hosts() {
        assert_eq!(
            validate_allowlisted_https_url(STATUS_SUMMARY_URL).expect("status url ok"),
            ("xcr-credits.net".to_owned(), 443)
        );
        assert_eq!(
            validate_allowlisted_https_url(EXPLORER_SUMMARY_URL).expect("explorer url ok"),
            ("live.xcr-credits.net".to_owned(), 443)
        );
        assert!(validate_allowlisted_https_url("http://xcr-credits.net/status/summary.json").is_err());
        assert!(validate_allowlisted_https_url("https://evil.example.com/summary.json").is_err());
        assert!(validate_allowlisted_https_url("https://127.0.0.1/status/summary.json").is_err());
        assert!(validate_allowlisted_https_url("https://xcr-credits.net:8443/status").is_err());
    }
}
