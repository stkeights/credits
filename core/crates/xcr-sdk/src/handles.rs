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

//! Human-Readable **`@handle` Payment Resolution** (`.well-known/xcr-pay.json` + Local Address Book).
//!
//! Allows users and merchants to pay memorable identifiers like `cashier@127.0.0.1:8080`,
//! `coffee@merchant.lan`, or saved `@mom` nicknames instead of manually copying 140-character
//! `address/private:<hex>` strings, while still deriving a fresh unlinkable one-time stealth
//! output for every single transaction.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use xcr_crypto::StealthMetaAddress;

use crate::http_client::{
    is_literal_loopback_host, reject_private_ip, resolve_socket_addrs_timeout,
};
use crate::payment_uri::url_encode;

/// Maximum byte size accepted for a `.well-known/xcr-pay.json` handle resolution response.
const MAX_HANDLE_RESPONSE_BYTES: usize = 16_384;

pub use xcr_contracts::handles::*;

/// Local TSV address-book mapping `@alias` -> `address/private:...` Stealth Meta-Address URI.
#[derive(Clone, Debug, Default)]
pub struct LocalHandleBook {
    entries: BTreeMap<String, String>,
}

impl LocalHandleBook {
    pub fn load(path: &Path) -> Self {
        let mut entries = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((alias, uri)) = trimmed.split_once('\t')
                    && StealthMetaAddress::from_uri(uri.trim()).is_some()
                {
                    entries.insert(normalize_alias(alias), uri.trim().to_owned());
                }
            }
        }
        Self { entries }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut buf = String::new();
        for (alias, uri) in &self.entries {
            buf.push_str(alias);
            buf.push('\t');
            buf.push_str(uri);
            buf.push('\n');
        }
        xcr_secrets::write_owner_only_file(path, buf.as_bytes())
    }

    pub fn upsert(&mut self, alias: &str, stealth_uri: &str) -> bool {
        if StealthMetaAddress::from_uri(stealth_uri.trim()).is_none() {
            return false;
        }
        self.entries
            .insert(normalize_alias(alias), stealth_uri.trim().to_owned());
        true
    }

    pub fn resolve(&self, alias: &str) -> Option<StealthMetaAddress> {
        let uri = self.entries.get(&normalize_alias(alias))?;
        StealthMetaAddress::from_uri(uri)
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
}

fn normalize_alias(s: &str) -> String {
    s.trim().trim_start_matches('@').to_ascii_lowercase()
}

/// Splits the `host[:port]` of a domain handle, or refuses it.
///
/// The host is ASCII letters, digits, dots and hyphens, or an IPv6 address in square brackets.
/// The port, if any, is one to five ASCII digits naming a real port, and nothing may follow it.
/// The text after a colon used to be passed on unread, so `$pay.example.com:@evil.example` was
/// taken as a handle at `pay.example.com`; a handle is typed, pasted or scanned, so every byte of
/// it is checked here.
pub(crate) fn split_handle_authority(host_port: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        let (host, port) = match host_port.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        (host, port)
    };
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok().filter(|n| *n != 0)?)
        }
    };
    Some((host, port))
}

/// Resolves a domain handle (`user@host[:port]` or `$host[:port]`) over HTTP/1.1 (loopback
/// only) or HTTPS (`curl --max-redirs 0`) via `GET /.well-known/xcr-pay.json?user=<user>`,
/// cryptographically verifying that the returned `stealth_uri` contains a valid canonical
/// Curve25519 `spend_pub` point.
pub fn resolve_remote_handle(handle: &str, timeout: Duration) -> io::Result<StealthMetaAddress> {
    resolve_remote_handle_for_network(handle, None, timeout)
}

/// Like [`resolve_remote_handle`], and when `expected_network` is `Some(chain_id)` also checks
/// that the returned JSON `"network"` field matches `chain_id` (refusing cross-network handle
/// substitution such as paying a testnet handle on mainnet).
pub fn resolve_remote_handle_for_network(
    handle: &str,
    expected_network: Option<&str>,
    timeout: Duration,
) -> io::Result<StealthMetaAddress> {
    let trimmed = handle.trim();
    let (user, host_port) = if let Some(rest) = trimmed.strip_prefix('$') {
        ("default", rest)
    } else if let Some((u, hp)) = trimmed.trim_start_matches('@').split_once('@') {
        if u.is_empty() || hp.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid user@domain handle",
            ));
        }
        (u, hp)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be `user@domain[:port]` or `$domain[:port]`",
        ));
    };

    let Some((host_only, port)) = split_handle_authority(host_port) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid handle host authority",
        ));
    };

    // Only literal loopback authorities may use plaintext HTTP for local gateway development.
    // Never probe DNS to decide loopback: a hostile remote domain pointing A/AAAA at 127.0.0.1
    // must NOT downgrade to plaintext HTTP or hit local services.
    let is_loopback_target = is_literal_loopback_host(host_only);

    let body = if is_loopback_target {
        let addr_spec = match port {
            Some(p) => {
                if host_only.contains(':') {
                    format!("[{host_only}]:{p}")
                } else {
                    format!("{host_only}:{p}")
                }
            }
            None => {
                if host_only.contains(':') {
                    format!("[{host_only}]:80")
                } else {
                    format!("{host_only}:80")
                }
            }
        };
        let addrs = resolve_socket_addrs_timeout(&addr_spec, timeout)?;
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "could not resolve handle host",
            ));
        }
        for sa in &addrs {
            if !sa.ip().to_canonical().is_loopback() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "plaintext HTTP handle resolution is restricted to loopback; remote handles require HTTPS",
                ));
            }
        }
        let sock_addr = addrs[0];
        let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let req = format!(
            "GET /.well-known/xcr-pay.json?user={} HTTP/1.1\r\nHost: {host_only}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            url_encode(user)
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut raw = Vec::with_capacity(2048);
        stream
            .take((MAX_HANDLE_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_HANDLE_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP handle response exceeded 16 KiB limit",
            ));
        }
        let text = String::from_utf8_lossy(&raw);
        let (_, b) = text.split_once("\r\n\r\n").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP handle response")
        })?;
        b.to_owned()
    } else {
        if port == Some(80) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remote @handle resolution refuses plaintext port 80; use HTTPS",
            ));
        }
        let https_port = port.unwrap_or(443);
        let addr_spec = if host_only.contains(':') {
            format!("[{host_only}]:{https_port}")
        } else {
            format!("{host_only}:{https_port}")
        };
        let addrs = resolve_socket_addrs_timeout(&addr_spec, timeout)?;
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "could not resolve remote handle host",
            ));
        }
        for sa in &addrs {
            reject_private_ip(sa.ip())?;
        }
        let pinned_ip = addrs[0].ip().to_canonical();
        let curl_path = find_system_curl().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTPS handle resolution failed (system curl binary not found)",
            )
        })?;
        let url = format!(
            "https://{host_port}/.well-known/xcr-pay.json?user={}",
            url_encode(user)
        );
        let args = build_hardened_curl_args(host_only, https_port, pinned_ip, timeout, &url);
        let mut child = Command::new(&curl_path)
            .args(&args)
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("CURL_HOME")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("HTTPS handle resolution failed (curl unavailable): {e}"),
                )
            })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            io::Error::other("HTTPS handle resolution failed (missing curl stdout pipe)")
        })?;
        let mut buf = Vec::new();
        let read_res = stdout
            .take((MAX_HANDLE_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf);
        if buf.len() > MAX_HANDLE_RESPONSE_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPS handle response exceeded 16 KiB limit",
            ));
        }
        let status = child.wait()?;
        read_res?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTPS handle lookup failed for {host_port}"),
            ));
        }
        String::from_utf8(buf).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTPS handle response")
        })?
    };

    if let Some(expected) = expected_network {
        let reported = extract_json_string_field(&body, "network").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing `network` in .well-known/xcr-pay.json",
            )
        })?;
        if !handle_networks_match(expected, &reported) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "handle `{handle}` is for network `{reported}`, not active network `{expected}`"
                ),
            ));
        }
    }

    let uri = extract_json_string_field(&body, "stealth_uri").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing `stealth_uri` in .well-known/xcr-pay.json",
        )
    })?;
    StealthMetaAddress::from_uri(&uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Curve25519 StealthMetaAddress in .well-known/xcr-pay.json",
        )
    })
}

/// Looks up the OS-installed `curl` binary from fixed system paths only (never searching the
/// current working directory or arbitrary untrusted relative PATH entries).
fn find_system_curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let candidate = root.join("System32").join("curl.exe");
        fs::symlink_metadata(&candidate)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .map(|_| candidate)
    }
    #[cfg(not(windows))]
    {
        for dir in ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
            let candidate = Path::new(dir).join("curl");
            if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Builds the hardened `curl` argument list for remote HTTPS handle resolution:
/// - `-q` (`--disable`) MUST be the very first argument so `~/.curlrc` / `_curlrc` is never read.
/// - `--noproxy *` prevents proxy-based SSRF or `--resolve` bypass.
/// - `--resolve host:port:ip` pins the pre-validated public IP (blocking DNS rebinding).
fn build_hardened_curl_args(
    host_only: &str,
    https_port: u16,
    pinned_ip: IpAddr,
    timeout: Duration,
    url: &str,
) -> Vec<String> {
    let secs = timeout.as_secs().clamp(1, 15).to_string();
    let mut args = vec![
        String::from("-q"),
        String::from("--noproxy"),
        String::from("*"),
        String::from("--proto"),
        String::from("=https"),
        String::from("--proto-redir"),
        String::from("=https"),
        String::from("--tlsv1.2"),
        String::from("--max-redirs"),
        String::from("0"),
        String::from("--globoff"),
        String::from("-fsS"),
        String::from("--max-filesize"),
        MAX_HANDLE_RESPONSE_BYTES.to_string(),
        String::from("--connect-timeout"),
        secs.clone(),
        String::from("--max-time"),
        secs,
    ];
    if host_only.parse::<IpAddr>().is_err() {
        let pin = match pinned_ip {
            IpAddr::V4(v4) => format!("{host_only}:{https_port}:{v4}"),
            IpAddr::V6(v6) => format!("{host_only}:{https_port}:[{v6}]"),
        };
        args.push(String::from("--resolve"));
        args.push(pin);
    }
    args.push(String::from("-H"));
    args.push(String::from("Accept: application/json"));
    args.push(String::from("--"));
    args.push(url.to_owned());
    args
}

/// Maps exact canonical Credits network names and chain IDs to their canonical family.
/// Never uses substring `.contains(...)` matching (so e.g. `"testnet-not-mainnet"` never matches
/// `"mainnet"`).
fn canonical_network_family(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "xcr-mainnet" | "xcr-mainnet-v1" | "xcr-mainnet-2027" => Some("mainnet"),
        "testnet" | "testnet-beta" | "global public testnet" | "xcr-testnet-beta-2027" => {
            Some("testnet")
        }
        "devnet" | "local-devnet" | "local devnet" | "xcr-devnet-local" => Some("devnet"),
        _ => None,
    }
}

fn handle_networks_match(expected: &str, reported: &str) -> bool {
    let exp = expected.trim();
    let rep = reported.trim();
    if exp.is_empty() || rep.is_empty() {
        return false;
    }
    if exp.eq_ignore_ascii_case(rep) {
        return true;
    }
    // If both are explicit `xcr-...` chain IDs, they must match verbatim.
    if exp.to_ascii_lowercase().starts_with("xcr-") && rep.to_ascii_lowercase().starts_with("xcr-")
    {
        return false;
    }
    match (canonical_network_family(exp), canonical_network_family(rep)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Formats the `.well-known/xcr-pay.json` payload served by `xcr-gateway` so any merchant
/// gateway automatically acts as a live resolvable `@handle` endpoint.
pub fn format_well_known_pay_json(
    handle_name: &str,
    stealth: &StealthMetaAddress,
    network: &str,
) -> String {
    format!(
        r#"{{"handle":"{}","network":"{}","stealth_uri":"{}"}}"#,
        escape_json(handle_name),
        escape_json(network),
        stealth.to_uri()
    )
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    crate::http_client::json_string_field(json, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use xcr_crypto::StealthKeypair;

    #[test]
    fn remote_well_known_handle_and_local_book_resolve_cleanly() {
        let kp = StealthKeypair::from_seed(&[0x33; 32]);
        let meta = kp.meta_address();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let json_body = format_well_known_pay_json("coffee", &meta, "xcr-testnet-beta-2027");
        thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json_body.len(),
                    json_body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let handle = format!("coffee@127.0.0.1:{port}");
        let resolved = resolve_remote_handle(&handle, Duration::from_secs(2)).unwrap();
        assert_eq!(resolved, meta);

        let mut book = LocalHandleBook::default();
        assert!(book.upsert("@CoffeeShop", &meta.to_uri()));
        assert_eq!(book.resolve("coffeeshop"), Some(meta));
    }
    #[test]
    fn a_handle_authority_is_read_to_its_last_byte() {
        assert_eq!(
            split_handle_authority("pay.example.com"),
            Some(("pay.example.com", None))
        );
        assert_eq!(
            split_handle_authority("127.0.0.1:8080"),
            Some(("127.0.0.1", Some(8080)))
        );
        assert_eq!(split_handle_authority("[::1]"), Some(("::1", None)));
        assert_eq!(
            split_handle_authority("[::1]:8080"),
            Some(("::1", Some(8080)))
        );
        for bad in [
            "",
            ":80",
            "pay.example.com:",
            "pay.example.com:@evil.example",
            "pay.example.com:80/x",
            "pay.example.com:80:80",
            "pay.example.com:0",
            "pay.example.com:65536",
            "pay.example.com:000080",
            "pay.example.com:8\n0",
            "pay.example.com:\u{0668}\u{0660}",
            "pay example.com",
            "::1",
            "[]",
            "[::1]x",
            "[::1]:",
            "[pay.example.com]:80",
        ] {
            assert_eq!(split_handle_authority(bad), None, "{bad:?}");
            assert!(
                resolve_remote_handle(&format!("maya@{bad}"), Duration::from_millis(50)).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn remote_handle_verifies_network_and_parses_escaped_json_strings() {
        let kp = StealthKeypair::from_seed(&[0x39; 32]);
        let meta = kp.meta_address();

        // Decoy `"stealth_uri":` inside another string value must not hijack extraction.
        let escaped = format!(
            r#"{{"note":"ignore \"stealth_uri\": \"bad\"","network":"Global Public Testnet","stealth_uri":"{}"}}"#,
            meta.to_uri()
        );
        assert_eq!(
            extract_json_string_field(&escaped, "stealth_uri").as_deref(),
            Some(meta.to_uri().as_str())
        );

        assert!(handle_networks_match(
            "xcr-testnet-beta-2027",
            "Global Public Testnet"
        ));
        assert!(handle_networks_match("xcr-mainnet-v1", "Mainnet"));
        assert!(!handle_networks_match(
            "xcr-mainnet-v1",
            "Global Public Testnet"
        ));
        assert!(!handle_networks_match(
            "xcr-mainnet-v1",
            "xcr-testnet-beta-2027"
        ));
        assert!(!is_literal_loopback_host("127.0.0.1.nip.io"));
        assert!(is_literal_loopback_host("127.0.0.1"));
        assert!(is_literal_loopback_host("localhost"));
        assert!(is_literal_loopback_host("::1"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let json_body = format_well_known_pay_json("coffee", &meta, "xcr-testnet-beta-2027");
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let mut req = [0u8; 512];
                    let _ = sock.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_body.len(),
                        json_body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
            }
        });
        let handle = format!("coffee@127.0.0.1:{port}");
        assert!(
            resolve_remote_handle_for_network(
                &handle,
                Some("xcr-mainnet-v1"),
                Duration::from_secs(2)
            )
            .is_err()
        );
        assert_eq!(
            resolve_remote_handle_for_network(
                &handle,
                Some("xcr-testnet-beta-2027"),
                Duration::from_secs(2)
            )
            .unwrap(),
            meta
        );
    }

    #[test]
    fn handle_networks_match_rejects_substring_spoofing_and_hardens_curl_args() {
        assert!(!handle_networks_match(
            "xcr-mainnet-2027",
            "testnet-not-mainnet"
        ));
        assert!(!handle_networks_match("xcr-mainnet-2027", "fake-mainnet"));
        assert!(!handle_networks_match("xcr-mainnet-2027", "xcr-mainnet-v1"));
        assert!(!handle_networks_match(
            "xcr-testnet-beta-2027",
            "devnet-testnet"
        ));
        assert!(!handle_networks_match("Mainnet", "not-mainnet"));
        assert!(handle_networks_match("xcr-mainnet-2027", "Mainnet"));
        assert!(handle_networks_match("xcr-devnet-local", "Local Devnet"));

        // Verify `-q` is the VERY FIRST arg, `--noproxy *` & `--resolve` pin are present.
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let args = build_hardened_curl_args(
            "pay.example.com",
            443,
            public_v6,
            Duration::from_secs(5),
            "https://pay.example.com/.well-known/xcr-pay.json?user=alice",
        );
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(args.windows(2).any(|w| w == ["--noproxy", "*"]));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--max-redirs", "0"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "--resolve",
                "pay.example.com:443:[2606:2800:220:1:248:1893:25c8:1946]",
            ]
        }));

        // Direct private/metadata remote handles are rejected before spawning curl.
        for ssrf in [
            "alice@169.254.169.254",
            "alice@10.0.0.1",
            "alice@[fc00::1]",
            "alice@[64:ff9b::7f00:1]",
            "alice@[2002:7f00:1::1]",
            "alice@[fec0::1]",
        ] {
            let err = resolve_remote_handle(ssrf, Duration::from_millis(200)).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "expected SSRF rejection for {ssrf}"
            );
        }
        // Dotted-quad embedded IPv6 inside brackets is rejected at authority parsing.
        assert_eq!(
            resolve_remote_handle("alice@[64:ff9b::127.0.0.1]", Duration::from_millis(200))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
