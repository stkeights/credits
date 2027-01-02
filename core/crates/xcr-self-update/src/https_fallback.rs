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

//! The HTTPS fallback for a release binary that no peer serves: pre-resolves DNS to reject every
//! private, loopback, link-local, metadata, and NAT64 address, pins the verified IP via
//! `--resolve host:port:ip`, runs `curl` on a worker thread with `-q --noproxy '*' --proto =https
//! --max-redirs 0`, and stream-reads stdout under a hard byte limit so chunked transfer-encoding
//! responses can never exhaust disk or RAM (WAL Audit H-4).
//!
//! What comes back is checked against the signed manifest (length, SHA-256, chunk root) like any
//! swarm download before it is staged.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use super::*;

/// The longest one fallback download may take.
const HTTPS_FETCH_MAX_SECS: &str = "30";
const HTTPS_FETCH_TIMEOUT: Duration = Duration::from_secs(35);

/// Validates that `p` is a rooted local Windows drive path (`C:\...` or `\\?\C:\...`) with no
/// `.` / `..` traversal components and NEVER a UNC (`\\attacker\share`, `\\?\UNC\...`,
/// `//attacker/share`) or device-namespace (`\\.\...`) prefix (`RB2-M04`, `RB4-LOW-02`).
#[cfg_attr(not(windows), allow(dead_code))]
fn is_trusted_windows_system_root(p: &Path) -> bool {
    if let Some(s) = p.to_str() {
        if (s.starts_with(r"\\") && !s.starts_with(r"\\?\")) || s.starts_with("//") {
            return false;
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            let b = rest.as_bytes();
            if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
                return false;
            }
        }
    }
    if p.components().any(|c| match c {
        Component::ParentDir | Component::CurDir => true,
        Component::Normal(seg) => seg == "." || seg == "..",
        _ => false,
    }) {
        return false;
    }
    #[cfg(windows)]
    {
        p.is_absolute()
            && matches!(
                p.components().next(),
                Some(Component::Prefix(pr))
                    if matches!(pr.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            )
    }
    #[cfg(not(windows))]
    {
        let Some(s) = p.to_str() else {
            return false;
        };
        let normalized = s.strip_prefix(r"\\?\").unwrap_or(s);
        let b = normalized.as_bytes();
        let rooted_drive = b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/');
        rooted_drive
            && !normalized
                .split(['\\', '/'])
                .any(|seg| seg == "." || seg == "..")
    }
}

/// Resolves the trusted absolute Windows inbox `curl.exe` path strictly inside
/// `%SystemRoot%\System32\curl.exe` (falling back to `C:\Windows\System32\curl.exe` when
/// `SystemRoot` is unset, empty, relative, UNC/device-prefixed, or contains `.` / `..` traversal
/// components), never falling back to bare `"curl"` or CWD/`PATH` lookup (`RB2-M04`, `RB4-LOW-02`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_curl_path_from_system_root(system_root: Option<&OsStr>) -> PathBuf {
    let base = system_root
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_trusted_windows_system_root(p))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    base.join("System32").join("curl.exe")
}

/// Returns the default absolute `curl` executable path for this platform (`RB2-M04`).
pub(crate) fn default_curl_program() -> OsString {
    #[cfg(windows)]
    {
        windows_curl_path_from_system_root(std::env::var_os("SystemRoot").as_deref())
            .into_os_string()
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

pub(super) fn ipv4_is_non_public(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // 0.0.0.0/8 "this network"
        || o[0] == 0
        // RFC 6598 Carrier-Grade NAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // RFC 6890 IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // RFC 2544 benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // Reserved / future use 240.0.0.0/4
        || o[0] >= 240
}

pub(super) fn ipv6_is_non_public(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return ipv4_is_non_public(&v4);
    }
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 (RFC 8215).
    if seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2] <= 1) {
        return true;
    }
    // SIIT IPv4-translated ::ffff:0:0:0/96 (RFC 2765).
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0 {
        return true;
    }
    // 6to4 2002::/16 (RFC 3056): reject any embedded non-public IPv4 (or tunnelled loopback/meta).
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
    // Teredo 2001::/32 (RFC 4380) and Discard-Only 100::/64 (RFC 6666).
    if (seg[0] == 0x2001 && seg[1] == 0)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
    {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfe80
        // fec0::/10 deprecated site-local (RFC 3879, RB2-M04)
        || (seg[0] & 0xffc0) == 0xfec0
        // fc00::/7 unique-local (includes AWS IMDSv2 IPv6 fd00:ec2::254)
        || (seg[0] & 0xfe00) == 0xfc00
}

/// Returns `true` iff `ip` is a globally routable public address (not private, loopback,
/// link-local, cloud metadata, CGNAT, ULA, NAT64, multicast, or unspecified).
pub(super) fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !ipv4_is_non_public(&v4),
        IpAddr::V6(v6) => !ipv6_is_non_public(&v6),
    }
}

fn parse_valid_port(port: &str) -> Option<u16> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p = port.parse::<u16>().ok()?;
    (p > 0).then_some(p)
}

/// Parses an acceptable `https://` URL into `(host_without_brackets, port)`.
pub(super) fn parse_https_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    if rest.is_empty()
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || rest.contains('\\')
    {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let (ip6_str, after_close) = after_open.split_once(']')?;
        if ip6_str.is_empty() || ip6_str.contains('%') {
            return None;
        }
        let port = if after_close.is_empty() {
            443
        } else {
            parse_valid_port(after_close.strip_prefix(':')?)?
        };
        let ip6 = ip6_str.parse::<Ipv6Addr>().ok()?;
        if ipv6_is_non_public(&ip6) {
            return None;
        }
        return Some((ip6.to_string(), port));
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, parse_valid_port(p)?),
        None => (authority, 443),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }

    let lower = host.to_ascii_lowercase();
    if !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
        || lower == "internal"
        || lower.ends_with(".internal")
    {
        return None;
    }

    let last_label = lower.rsplit('.').next().unwrap_or("");
    if last_label
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit())
    {
        // Numeric TLD implies an IPv4 literal (rejecting octal/hex/short-form IPv4 tricks).
        let ip4 = lower.parse::<Ipv4Addr>().ok()?;
        if lower
            .split('.')
            .any(|seg| seg.len() > 1 && seg.starts_with('0'))
        {
            return None;
        }
        if ipv4_is_non_public(&ip4) {
            return None;
        }
        return Some((ip4.to_string(), port));
    }
    if let Ok(ip4) = lower.parse::<Ipv4Addr>() {
        if ipv4_is_non_public(&ip4) {
            return None;
        }
        return Some((ip4.to_string(), port));
    }
    Some((lower, port))
}

/// Whether the node may fetch `url`: `https://` over a public host, with no spaces, control
/// characters, userinfo, globbing exploits, loopback (`localhost`, `127.0.0.0/8`, `[::1]`),
/// `.local`/`.internal` names, RFC1918 private addresses, NAT64 (`64:ff9b::/96`), or
/// link-local / cloud-metadata addresses (`169.254/16`, `[fe80::/10]`, `[fd00::/8]`).
pub(super) fn https_url_is_acceptable(url: &str) -> bool {
    parse_https_host_port(url).is_some()
}

/// Pre-resolves `url`'s host using `resolver` and verifies that **every** returned IP is public.
/// Returns `(host, port, pinned_ip)` so `curl` can be pinned with `--resolve host:port:ip`
/// without any DNS-rebinding TOCTOU window (WAL Audit H-4).
pub(super) fn resolve_and_pin_public_ip_with<F>(
    url: &str,
    resolver: F,
) -> Result<(String, u16, IpAddr), String>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>>,
{
    let (host, port) = parse_https_host_port(url)
        .ok_or_else(|| "refused unacceptable HTTPS fallback URL".to_owned())?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip_is_public(ip) {
            return Err(format!("refused non-public HTTPS target IP {ip}"));
        }
        return Ok((host, port, ip));
    }
    let addrs = resolver(&host, port)
        .map_err(|e| format!("DNS resolution failed for HTTPS fallback host {host}: {e}"))?;
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {host}"));
    }
    for sa in &addrs {
        if !ip_is_public(sa.ip()) {
            return Err(format!(
                "refused HTTPS fallback host {host}: resolved to non-public IP {}",
                sa.ip()
            ));
        }
    }
    Ok((host, port, addrs[0].ip()))
}

fn system_dns_resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

pub(super) fn format_curl_resolve_arg(host: &str, port: u16, ip: IpAddr) -> String {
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

/// One fallback download running on its worker thread.
pub(super) struct HttpsFetch {
    result: Receiver<Result<Vec<u8>, String>>,
}

impl HttpsFetch {
    /// Starts fetching `url` (at most `max_bytes`, streamed directly from `curl` stdout under a
    /// hard byte cap) on a new thread. Returns at once.
    pub(super) fn start(
        curl: OsString,
        url: String,
        max_bytes: u64,
        pinned_ip_override: Option<IpAddr>,
    ) -> io::Result<Self> {
        let (tx, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("xcr-update-https".to_owned())
            .spawn(move || {
                let out = fetch(&curl, &url, max_bytes, pinned_ip_override);
                let _ = tx.send(out);
            })?;
        Ok(Self { result })
    }

    /// The download's outcome once it has finished; `None` while it is still running. Never
    /// blocks.
    pub(super) fn poll(&self) -> Option<Result<Vec<u8>, String>> {
        match self.result.try_recv() {
            Ok(out) => Some(out),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("the download thread stopped".to_owned())),
        }
    }

    #[cfg(test)]
    pub(super) fn from_receiver_for_test(result: Receiver<Result<Vec<u8>, String>>) -> Self {
        Self { result }
    }
}

/// Hardened curl flags: `-q` MUST be first so `~/.curlrc` cannot override security flags;
/// `--noproxy '*'` disables proxy env vars; `--proto =https` & `--max-redirs 0` forbid scheme
/// downgrades and SSRF redirects.
pub(super) const CURL_SAFE_HTTPS_FLAGS: [&str; 14] = [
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
    "--max-time",
    HTTPS_FETCH_MAX_SECS,
];

/// Maximum explicit SSRF-validated HTTPS redirect hops followed in Rust while keeping curl
/// itself pinned at `--max-redirs 0` (supports GitHub Release `302` -> `objects.githubusercontent.com`
/// without ever letting curl follow unvalidated or private-IP redirects).
const MAX_HTTPS_REDIRECT_HOPS: usize = 3;

/// Parses a `301`/`302`/`303`/`307`/`308` redirect target from curl `--dump-header` output,
/// strictly requiring an absolute `https://` URL (rejecting scheme downgrades and relative paths).
pub(super) fn parse_https_redirect_location(headers: &str) -> Result<Option<String>, String> {
    let mut status_code: Option<u16> = None;
    let mut location: Option<String> = None;
    for raw_line in headers.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("HTTP/") {
            status_code = rest
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok());
            location = None;
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("location")
        {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                location = Some(trimmed.to_owned());
            }
        }
    }
    let Some(code) = status_code else {
        return Ok(None);
    };
    if !matches!(code, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let loc = location.ok_or_else(|| format!("HTTPS redirect {code} missing Location header"))?;
    if !loc.starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS or relative redirect Location from HTTP {code}"
        ));
    }
    Ok(Some(loc))
}

fn fetch(
    curl: &OsString,
    url: &str,
    max_bytes: u64,
    pinned_ip_override: Option<IpAddr>,
) -> Result<Vec<u8>, String> {
    if !Path::new(curl).is_absolute() {
        return Err("refusing non-absolute curl binary path".to_owned());
    }
    let mut current_url = url.to_owned();
    let started = Instant::now();
    for hop in 0..=MAX_HTTPS_REDIRECT_HOPS {
        let (host, port, pinned_ip) = match pinned_ip_override {
            Some(ip) if hop == 0 => {
                resolve_and_pin_public_ip_with(&current_url, |_, p| {
                    Ok(vec![SocketAddr::new(ip, p)])
                })?
            }
            _ => resolve_and_pin_public_ip_with(&current_url, system_dns_resolve)?,
        };
        let resolve_arg = format_curl_resolve_arg(&host, port, pinned_ip);
        let hdr_path = env::temp_dir().join(format!(
            "xcr_https_hdr_{}_{}_{}.tmp",
            std::process::id(),
            hop,
            xcr_primitives::hex_encode(&xcr_crypto::os_random_32()[..8]),
        ));

        let mut command = Command::new(curl);
        crate::trial::isolate(&mut command);
        command
            .args(CURL_SAFE_HTTPS_FLAGS)
            .arg("--dump-header")
            .arg(&hdr_path)
            .arg("--max-filesize")
            .arg(max_bytes.to_string())
            .arg("--resolve")
            .arg(&resolve_arg)
            .arg("--")
            .arg(&current_url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = command
            .spawn()
            .map_err(|e| format!("could not run curl: {e}"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "curl had no stdout".to_owned())?;

        // Hard streaming byte limit: stops chunked transfer-encoding responses from exhausting disk
        // or RAM even when no `Content-Length` header is sent (`WAL Audit H-4`).
        let hard_cap = max_bytes.saturating_add(1);
        let mut bytes = Vec::with_capacity((max_bytes as usize).min(1024 * 1024));
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if started.elapsed() >= HTTPS_FETCH_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&hdr_path);
                return Err("HTTPS fallback download timed out".to_owned());
            }
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = hard_cap.saturating_sub(bytes.len() as u64) as usize;
                    let take = n.min(remaining);
                    bytes.extend_from_slice(&chunk[..take]);
                    if bytes.len() as u64 > max_bytes {
                        drop(stdout);
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = fs::remove_file(&hdr_path);
                        return Err("the download is larger than the signed binary".to_owned());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(stdout);
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(&hdr_path);
                    return Err(format!("read HTTPS stream: {e}"));
                }
            }
        }
        drop(stdout);
        let status = child
            .wait()
            .map_err(|e| format!("failed waiting for curl: {e}"))?;
        let headers = fs::read_to_string(&hdr_path).unwrap_or_default();
        let _ = fs::remove_file(&hdr_path);
        if !status.success() {
            return Err(format!("curl failed: {status}"));
        }
        if let Some(next_url) = parse_https_redirect_location(&headers)? {
            if hop >= MAX_HTTPS_REDIRECT_HOPS {
                return Err("HTTPS fallback exceeded maximum redirect hops".to_owned());
            }
            current_url = next_url;
            continue;
        }
        if bytes.len() as u64 > max_bytes {
            return Err("the download is larger than the signed binary".to_owned());
        }
        return Ok(bytes);
    }
    Err("HTTPS fallback exceeded maximum redirect hops".to_owned())
}

#[cfg(test)]
mod redirect_tests {
    use super::*;

    #[test]
    fn parse_https_redirect_location_accepts_https_302_and_rejects_downgrade() {
        let gh_302 = "HTTP/2 302 \r\nlocation: https://objects.githubusercontent.com/github-production-release-asset/foo.bin\r\ncontent-length: 0\r\n\r\n";
        assert_eq!(
            parse_https_redirect_location(gh_302).unwrap(),
            Some(
                "https://objects.githubusercontent.com/github-production-release-asset/foo.bin"
                    .to_owned()
            )
        );
        let ok_200 = "HTTP/2 200\r\ncontent-type: application/octet-stream\r\n\r\n";
        assert_eq!(parse_https_redirect_location(ok_200).unwrap(), None);

        let http_downgrade = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\n\r\n";
        assert!(
            parse_https_redirect_location(http_downgrade).is_err(),
            "must strictly reject http:// redirect downgrade"
        );
        let rel_redirect = "HTTP/1.1 302 Found\r\nLocation: /relative/path\r\n\r\n";
        assert!(
            parse_https_redirect_location(rel_redirect).is_err(),
            "must strictly reject relative redirect"
        );
    }
}
