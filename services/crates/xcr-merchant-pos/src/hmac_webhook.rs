// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! HMAC-SHA256 merchant webhook payload signing, verification, anti-replay tracking, and DNS-pinned
//! HTTPS delivery (`hmac_webhook.rs`).
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing the `X-XCR-Signature` header format (`t=...,v1=...`), HMAC-SHA256 signing string, or
//! webhook JSON payload schema breaks existing merchant webhook receivers.
//! See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_crypto::ct_eq_slice;
use xcr_http_kit::json_escape;
use xcr_primitives::{Amount, Hash32};

use crate::hmac::hmac_sha256_parts;
use crate::outbox;

/// The header a webhook's signature travels in.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-XCR-Signature";

/// How far a webhook's timestamp may be from the receiver's clock, by default: 5 minutes.
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `X-XCR-Signature` value for a webhook `body` sent at `timestamp` (unix seconds):
/// `t=<timestamp>,v1=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>`.
pub fn webhook_signature(secret: &str, timestamp: u64, body: &str) -> String {
    let t = timestamp.to_string();
    let mac = hmac_sha256_parts(secret.as_bytes(), &[t.as_bytes(), b".", body.as_bytes()]);
    format!("t={t},v1={}", hex(&mac))
}

/// Why [`verify_webhook`] refused a webhook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookSignatureError {
    Malformed,
    Mismatch,
    Stale,
    NoEventId,
}

impl std::fmt::Display for WebhookSignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed X-XCR-Signature header",
            Self::Mismatch => "X-XCR-Signature does not match the body",
            Self::Stale => "X-XCR-Signature timestamp is outside the tolerance (replayed?)",
            Self::NoEventId => "the webhook body does not start with an event id",
        })
    }
}

impl std::error::Error for WebhookSignatureError {}

/// A webhook whose signature and timestamp checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub timestamp: u64,
    pub event_id: String,
}

const MAX_EVENT_ID_LEN: usize = 64;

/// The event id a webhook body starts with (`{"id":"<id>",…`), if it has one.
pub fn webhook_event_id(body: &str) -> Option<&str> {
    let rest = body.strip_prefix(r#"{"id":""#)?;
    let (id, _) = rest.split_once('"')?;
    (!id.is_empty()
        && id.len() <= MAX_EVENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(id)
}

/// Checks a webhook as a merchant's server must, and returns its timestamp and event id.
pub fn verify_webhook(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<VerifiedWebhook, WebhookSignatureError> {
    let mut timestamp = None;
    let mut candidates = Vec::new();
    for item in header_value.trim().split(',') {
        let (k, v) = item
            .trim()
            .split_once('=')
            .ok_or(WebhookSignatureError::Malformed)?;
        match k {
            "t" if timestamp.is_none()
                && !v.is_empty()
                && v.len() <= 20
                && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                timestamp = Some(
                    v.parse::<u64>()
                        .map_err(|_| WebhookSignatureError::Malformed)?,
                );
            }
            "t" => return Err(WebhookSignatureError::Malformed),
            "v1" => candidates.push(v),
            _ => {}
        }
    }
    let t = timestamp.ok_or(WebhookSignatureError::Malformed)?;
    if candidates.is_empty() {
        return Err(WebhookSignatureError::Malformed);
    }
    let expected = webhook_signature(secret, t, body);
    let expected = expected.split_once(",v1=").map_or("", |(_, v)| v);
    let mut matched = false;
    for c in candidates {
        matched |= ct_eq_slice(c.to_ascii_lowercase().as_bytes(), expected.as_bytes());
    }
    if !matched {
        return Err(WebhookSignatureError::Mismatch);
    }
    if now_unix.abs_diff(t) > tolerance_secs {
        return Err(WebhookSignatureError::Stale);
    }
    let event_id = webhook_event_id(body).ok_or(WebhookSignatureError::NoEventId)?;
    Ok(VerifiedWebhook {
        timestamp: t,
        event_id: event_id.to_owned(),
    })
}

/// [`verify_webhook`], returning only the signed timestamp.
pub fn verify_webhook_signature(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<u64, WebhookSignatureError> {
    verify_webhook(secret, body, header_value, now_unix, tolerance_secs).map(|v| v.timestamp)
}

/// How long [`ProcessedWebhooks`] remembers an event id by default: 5 days.
pub const DEFAULT_PROCESSED_KEEP_SECS: u64 = 5 * 86_400;

/// Maximum number of event IDs retained in [`ProcessedWebhooks`] to bound memory and disk usage.
pub const MAX_PROCESSED_WEBHOOKS: usize = 65_536;

const _: () = assert!(
    DEFAULT_PROCESSED_KEEP_SECS > outbox::DELIVERY_WINDOW_SECS + DEFAULT_WEBHOOK_TOLERANCE_SECS
);

/// The event ids a merchant's server has already handled, so a retry or replayed delivery is
/// answered `200` and not acted on twice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessedWebhooks {
    seen: std::collections::BTreeMap<String, u64>,
    keep_secs: u64,
}

impl ProcessedWebhooks {
    pub fn new(keep_secs: u64) -> Self {
        Self {
            seen: std::collections::BTreeMap::new(),
            keep_secs,
        }
    }

    pub fn already_processed(&self, id: &str) -> bool {
        self.seen.contains_key(id)
    }

    fn evict_if_full(&mut self) {
        while self.seen.len() >= MAX_PROCESSED_WEBHOOKS {
            let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.seen.remove(&oldest);
        }
    }

    pub fn mark_processed(&mut self, id: &str, now_unix: u64) -> bool {
        let keep = self.keep_secs;
        self.seen
            .retain(|_, at| now_unix.saturating_sub(*at) <= keep);
        if self.seen.contains_key(id) {
            return false;
        }
        self.evict_if_full();
        self.seen.insert(id.to_owned(), now_unix);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    pub fn load(path: &std::path::Path, keep_secs: u64) -> io::Result<Self> {
        let mut set = Self::new(keep_secs);
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(set),
            Err(e) => return Err(e),
        };
        for line in text.lines() {
            let mut parts = line.split(' ');
            let (Some(id), Some(at), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a processed-webhooks file",
                ));
            };
            let at = at
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad time"))?;
            if !set.seen.contains_key(id) && set.seen.len() >= MAX_PROCESSED_WEBHOOKS {
                set.evict_if_full();
            }
            set.seen.insert(id.to_owned(), at);
        }
        Ok(set)
    }

    pub fn save(&self, path: &std::path::Path) -> io::Result<()> {
        let text: String = self
            .seen
            .iter()
            .map(|(id, at)| format!("{id} {at}\n"))
            .collect();
        outbox::write_durably(path, text.as_bytes())
    }
}

/// Retired public default webhook secret (always refused).
pub const RETIRED_DEFAULT_WEBHOOK_SECRET: &str = "whsec_xcr_default";

/// The shortest webhook secret accepted.
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;

/// A new random webhook secret: `whsec_` and 64 hex digits (256 bits from the OS).
pub fn generate_webhook_secret() -> String {
    format!(
        "whsec_{}",
        xcr_primitives::Hash32(xcr_crypto::os_random_32()).to_hex()
    )
}

/// Checks a webhook secret is fit to sign notifications and checkout intents.
pub fn check_webhook_secret(secret: &str) -> Result<(), String> {
    if secret == RETIRED_DEFAULT_WEBHOOK_SECRET {
        return Err(format!(
            "the webhook secret `{RETIRED_DEFAULT_WEBHOOK_SECRET}` is public, so anyone could forge a notification with it; choose your own"
        ));
    }
    if secret.chars().count() < MIN_WEBHOOK_SECRET_LEN {
        return Err(format!(
            "the webhook secret must be at least {MIN_WEBHOOK_SECRET_LEN} characters"
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WebhookTarget<'a> {
    https: bool,
    authority: &'a str,
    host: &'a str,
    port: u16,
    path: String,
}

impl WebhookTarget<'_> {
    fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    fn pinned_address(&self) -> io::Result<IpAddr> {
        let refuse = |why: String| io::Error::new(io::ErrorKind::PermissionDenied, why);
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return if is_link_local(ip) || ip.is_unspecified() || ip.is_multicast() {
                Err(refuse(format!(
                    "the webhook address {ip} is not one a webhook may be sent to"
                )))
            } else {
                Ok(ip)
            };
        }
        let found = (self.host, self.port).to_socket_addrs()?.map(|a| a.ip());
        choose_webhook_address(found, self.is_loopback()).ok_or_else(|| {
            refuse(format!(
                "the webhook host {} resolves to no public address; to deliver to a private network, write the server's IP address in the URL",
                self.host
            ))
        })
    }
}

fn choose_webhook_address(
    found: impl IntoIterator<Item = IpAddr>,
    localhost: bool,
) -> Option<IpAddr> {
    let allowed: Vec<IpAddr> = found
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| {
            if localhost {
                ip.is_loopback()
            } else {
                is_public_address(*ip)
            }
        })
        .collect();
    allowed
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| allowed.first())
        .copied()
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub(crate) fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0064 && s[1] == 0xff9b)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] & 0xe000) != 0x2000)
        }
    }
}

fn parse_webhook_url(url: &str) -> Result<WebhookTarget<'_>, String> {
    if url.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err(String::from(
            "the webhook URL must not contain spaces, control characters or non-ASCII characters (percent-encode them)",
        ));
    }
    if url.contains(['{', '}', '\\', '"', '<', '>', '^', '`', '|']) {
        return Err(String::from(
            "the webhook URL must not contain any of { } \\ \" < > ^ ` | (percent-encode them)",
        ));
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(String::from("the webhook URL must start with https://"));
    };
    if rest.contains('#') {
        return Err(String::from("the webhook URL must not have a #fragment"));
    }
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    if authority.contains('@') {
        return Err(String::from(
            "the webhook URL must not contain a user name or password",
        ));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| String::from("the webhook URL has an unclosed [IPv6 address]"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(String::from("the webhook URL has a bad [IPv6 address]"));
        }
        match after {
            "" => (host, None),
            p => (
                host,
                Some(p.strip_prefix(':').ok_or_else(|| {
                    String::from("the webhook URL has text after its [IPv6 address]")
                })?),
            ),
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(String::from("the webhook URL has no host"));
    }
    if host.contains(['[', ']']) || path.contains(['[', ']']) {
        return Err(String::from(
            "the webhook URL may use [ ] only around an IPv6 address (percent-encode them elsewhere)",
        ));
    }
    let port = match port {
        None => {
            if https {
                443
            } else {
                80
            }
        }
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| String::from("the webhook URL has a bad port"))?,
    };
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Ok(WebhookTarget {
        https,
        authority,
        host,
        port,
        path,
    })
}

/// Checks a webhook URL can be delivered to (`https://`, or `http://` on loopback).
pub fn check_webhook_url(url: &str) -> Result<(), String> {
    let target = parse_webhook_url(url.trim())?;
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        if is_link_local(ip) || ip.is_unspecified() || ip.is_multicast() {
            return Err(format!(
                "the webhook address {ip} is not one a webhook may be sent to (link-local addresses such as 169.254.169.254 belong to cloud metadata services)"
            ));
        }
    }
    if !target.https {
        if target.is_loopback() {
            return Ok(());
        }
        return Err(String::from(
            "the webhook URL must start with https://; http:// is accepted only for this computer (localhost, 127.0.0.1 or [::1]), where the notification never crosses a network",
        ));
    }
    match Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) if st.success() => Ok(()),
        _ => Err(String::from(
            "https:// webhooks are sent with curl, which was not found; install curl",
        )),
    }
}

/// What a `payment.settled` webhook says about one payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentEvent {
    pub invoice: Option<String>,
    pub expected_bits: Option<u64>,
    pub received_bits: u64,
    pub amount: Amount,
    pub from: String,
    pub memo: String,
}

/// A new event id: `evt_` and 32 hex digits (128 bits from the OS).
pub fn new_event_id() -> String {
    format!("evt_{}", &Hash32(xcr_crypto::os_random_32()).to_hex()[..32])
}

/// The JSON body of a `payment.settled` webhook for `event`.
pub fn payment_event_json(event: &PaymentEvent, timestamp: u64, id: &str) -> String {
    let opt_str = |v: &Option<String>| {
        v.as_deref().map_or_else(
            || String::from("null"),
            |s| format!("\"{}\"", json_escape(s)),
        )
    };
    let expected = event
        .expected_bits
        .map_or_else(|| String::from("null"), |b| b.to_string());
    let paid = event.expected_bits.map_or_else(
        || String::from("null"),
        |b| (event.received_bits >= b).to_string(),
    );
    format!(
        r#"{{"id":"{}","event":"payment.settled","timestamp":{timestamp},"invoice":{},"expected_bits":{expected},"received_bits":{},"paid":{paid},"amount":"{}","bits":{},"one_time_address":"{}","memo":"{}"}}"#,
        json_escape(id),
        opt_str(&event.invoice),
        event.received_bits,
        event.amount.format_symbolic(),
        event.amount.bits(),
        json_escape(&event.from),
        json_escape(&event.memo),
    )
}

/// Why one delivery attempt did not succeed.
#[derive(Debug)]
pub enum DeliveryError {
    Transport(io::Error),
    Status(u16),
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::Status(c) => write!(f, "the receiver answered HTTP {c}"),
        }
    }
}

/// Makes one delivery attempt of a webhook `body`.
pub fn send_signed_webhook(
    webhook_url: &str,
    secret: &str,
    body: &str,
) -> Result<u16, DeliveryError> {
    let sig = webhook_signature(secret, now_unix(), body);
    match deliver(webhook_url, &sig, body) {
        Ok(code) if (200..300).contains(&code) => Ok(code),
        Ok(code) => Err(DeliveryError::Status(code)),
        Err(e) => Err(DeliveryError::Transport(e)),
    }
}

fn deliver(webhook_url: &str, sig: &str, body: &str) -> io::Result<u16> {
    if sig.contains(['\r', '\n', '\0']) || body.contains(['\r', '\n', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "webhook signature and JSON body must not contain raw CR, LF, or NUL bytes",
        ));
    }
    let url = webhook_url.trim();
    check_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let target =
        parse_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if target.https {
        return deliver_https(url, &target, sig, body);
    }
    let sock_addr: SocketAddr = (target.host, target.port)
        .to_socket_addrs()?
        .find(|a| a.ip().to_canonical().is_loopback())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "an http:// webhook must resolve to a loopback address",
            )
        })?;

    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{WEBHOOK_SIGNATURE_HEADER}: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        target.path,
        target.authority,
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut resp_buf = [0u8; 256];
    let n = stream.read(&mut resp_buf).unwrap_or(0);
    let first = String::from_utf8_lossy(&resp_buf[..n]);
    first
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP status in reply"))
}

fn curl_config_string(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .flat_map(|c| match c {
            '\\' => vec!['\\', '\\'],
            '"' => vec!['\\', '"'],
            other => vec![other],
        })
        .collect();
    format!("\"{cleaned}\"")
}

fn curl_https_config(
    url: &str,
    target: &WebhookTarget<'_>,
    pinned: Option<IpAddr>,
    sig: &str,
    body: &str,
) -> String {
    // Literal IP hosts (especially IPv6) do not undergo DNS lookup and cannot use curl's
    // `HOST:PORT:ADDR` `--resolve` syntax; omit `resolve =` when `target.host` is already an IP.
    let resolve = match pinned {
        Some(ip) if target.host.parse::<IpAddr>().is_err() => {
            let addr = match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            format!(
                "resolve = {}\n",
                curl_config_string(&format!("{}:{}:{addr}", target.host, target.port))
            )
        }
        _ => String::new(),
    };
    format!(
        "url = {}\n{resolve}request = \"POST\"\nheader = \"Content-Type: application/json\"\nheader = {}\ndata-raw = {}\n",
        curl_config_string(url),
        curl_config_string(&format!("{WEBHOOK_SIGNATURE_HEADER}: {sig}")),
        curl_config_string(body),
    )
}

fn curl_https_args() -> [&'static str; 24] {
    [
        "-q",
        "--config",
        "-",
        "--globoff",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "0",
        "--tlsv1.2",
        "--silent",
        "--connect-timeout",
        "5",
        "--max-time",
        "10",
        "--max-filesize",
        "65536",
        "--output",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
        "--write-out",
        "%{http_code} %{remote_ip}",
    ]
}

fn deliver_https(url: &str, target: &WebhookTarget<'_>, sig: &str, body: &str) -> io::Result<u16> {
    let pinned = Some(target.pinned_address()?);
    let config = curl_https_config(url, target, pinned, sig, body);
    let mut child = Command::new("curl")
        .args(curl_https_args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("https:// webhooks need curl: {e}"),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let written = String::from_utf8_lossy(&out.stdout);
    let (code, remote) = written
        .trim()
        .split_once(' ')
        .unwrap_or((written.trim(), ""));
    let code = code
        .parse::<u16>()
        .ok()
        .filter(|c| *c != 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "webhook delivery failed")
        })?;
    if let Some(ip) = pinned
        && remote
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map(|r| r.to_canonical())
            .ok()
            != Some(ip)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("curl connected to {remote}, not the checked address {ip}"),
        ));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn public_or_short_webhook_secrets_are_refused() {
        assert!(check_webhook_secret(RETIRED_DEFAULT_WEBHOOK_SECRET).is_err());
        assert!(check_webhook_secret("").is_err());
        assert!(check_webhook_secret("short-secret").is_err());
        assert!(check_webhook_secret("a long random secret").is_ok());

        let a = generate_webhook_secret();
        let b = generate_webhook_secret();
        assert_ne!(a, b);
        assert_eq!(a.len(), "whsec_".len() + 64);
        assert!(check_webhook_secret(&a).is_ok());
    }

    fn event() -> PaymentEvent {
        PaymentEvent {
            invoice: Some(String::from("WEB-102938")),
            expected_bits: Some(4_950_000),
            received_bits: 4_950_000,
            amount: Amount::from_chips(495).unwrap(),
            from: String::from("address:deadbeef1234"),
            memo: String::from("WEB-102938: Indie Game Key"),
        }
    }

    #[test]
    fn signed_merchant_webhook_delivers_and_verifies_hmac_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "whsec_sovereign_test_key";

        let receiver = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            raw
        });

        let url = format!("http://{addr}/hooks/xcr");
        let id = new_event_id();
        let sent = payment_event_json(&event(), now_unix(), &id);
        let code = send_signed_webhook(&url, secret, &sent).unwrap();
        assert_eq!(code, 200);

        let captured = receiver.join().unwrap();
        let (head, body) = captured.split_once("\r\n\r\n").unwrap();
        let sig_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("x-xcr-signature:"))
            .unwrap();
        let sig_val = sig_line.split_once(':').unwrap().1.trim();
        assert!(sig_val.starts_with("t="), "{sig_val}");
        let now = now_unix();
        let verified =
            verify_webhook(secret, body, sig_val, now, DEFAULT_WEBHOOK_TOLERANCE_SECS).unwrap();
        assert!(now.abs_diff(verified.timestamp) <= 2);
        assert_eq!(verified.event_id, id);
        assert_eq!(body, sent);
        assert_eq!(
            verify_webhook_signature("wrong_secret_value", body, sig_val, now, 300),
            Err(WebhookSignatureError::Mismatch)
        );
        for want in [
            r#""event":"payment.settled""#,
            r#""invoice":"WEB-102938""#,
            r#""expected_bits":4950000"#,
            r#""received_bits":4950000"#,
            r#""paid":true"#,
            r#""id":"evt_"#,
            "Indie Game Key",
        ] {
            assert!(body.contains(want), "{want} not in {body}");
        }
    }

    #[test]
    fn webhook_signature_is_standard_hmac_over_timestamp_and_body() {
        let body = r#"{"event":"payment.settled"}"#;
        let sig = webhook_signature("whsec_merchant_secret", 1_765_000_000, body);
        let mac = crate::hmac::hmac_sha256(
            b"whsec_merchant_secret",
            format!("1765000000.{body}").as_bytes(),
        );
        assert_eq!(sig, format!("t=1765000000,v1={}", hex(&mac)));

        let body = r#"{"id":"evt_5f1c0a9e2b7d4c38a6e1f0b9d2c4e7a1","event":"payment.settled","timestamp":1798761600,"invoice":"ORDER-1001","expected_bits":4950000,"received_bits":4950000,"paid":true,"amount":"∀ 4.950000 XCR","bits":4950000,"one_time_address":"address:abc","memo":"ORDER-1001: Flat white"}"#;
        let header =
            "t=1798761600,v1=d3838c29200d79304f33b9bb8b769f482b5a8debff4ca528d273c845534de61e";
        assert_eq!(webhook_signature("whsec_test", 1_798_761_600, body), header);
        let v = verify_webhook("whsec_test", body, header, 1_798_761_600, 300).unwrap();
        assert_eq!(v.event_id, "evt_5f1c0a9e2b7d4c38a6e1f0b9d2c4e7a1");
    }

    #[test]
    fn stale_tampered_or_malformed_webhooks_are_refused() {
        let secret = "whsec_merchant_secret";
        let body = payment_event_json(&event(), 1_765_000_000, "evt_1");
        let sig = webhook_signature(secret, 1_765_000_000, &body);
        let check = |b: &str, h: &str, now: u64| verify_webhook_signature(secret, b, h, now, 300);

        assert_eq!(check(&body, &sig, 1_765_000_000), Ok(1_765_000_000));
        assert_eq!(check(&body, &sig, 1_765_000_300), Ok(1_765_000_000));
        assert_eq!(check(&body, &sig, 1_764_999_700), Ok(1_765_000_000));
        assert_eq!(
            check(&body, &sig, 1_765_000_301),
            Err(WebhookSignatureError::Stale)
        );
        assert_eq!(
            check(&body, &sig, 1_764_999_699),
            Err(WebhookSignatureError::Stale)
        );
        let moved = sig.replace("t=1765000000", "t=1765000900");
        assert_eq!(
            check(&body, &moved, 1_765_000_900),
            Err(WebhookSignatureError::Mismatch)
        );
        let edited = body.replace("4950000", "4950001");
        assert_eq!(
            check(&edited, &sig, 1_765_000_000),
            Err(WebhookSignatureError::Mismatch)
        );
        let extended = format!("{body},\"paid\":true");
        assert_eq!(
            check(&extended, &sig, 1_765_000_000),
            Err(WebhookSignatureError::Mismatch)
        );
        let v1 = sig.split_once(",v1=").unwrap().1;
        let rotated = format!("t=1765000000,v1={},v1={v1}", "0".repeat(64));
        assert_eq!(check(&body, &rotated, 1_765_000_000), Ok(1_765_000_000));
        for bad in [
            "",
            "sha256=abcd",
            "v1=abcd",
            "t=1765000000",
            "t=,v1=00",
            "t=-5,v1=00",
            "t=1,t=2,v1=00",
        ] {
            assert_eq!(
                check(&body, bad, 1_765_000_000),
                Err(WebhookSignatureError::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn verified_webhooks_name_their_event_and_each_event_is_handled_once() {
        let secret = "whsec_merchant_secret";
        let body = payment_event_json(
            &event(),
            1_765_000_000,
            "evt_0123456789abcdef0123456789abcdef",
        );
        let first = webhook_signature(secret, 1_765_000_000, &body);
        let retry = webhook_signature(secret, 1_765_000_030, &body);
        let a = verify_webhook(secret, &body, &first, 1_765_000_001, 300).unwrap();
        let b = verify_webhook(secret, &body, &retry, 1_765_000_031, 300).unwrap();
        assert_eq!(a.event_id, "evt_0123456789abcdef0123456789abcdef");
        assert_eq!(a.event_id, b.event_id);
        assert_ne!(a.timestamp, b.timestamp);

        let mut done = ProcessedWebhooks::new(DEFAULT_PROCESSED_KEEP_SECS);
        assert!(!done.already_processed(&a.event_id));
        assert!(done.mark_processed(&a.event_id, 1_765_000_001));
        assert!(done.already_processed(&b.event_id));
        let replayed = verify_webhook(secret, &body, &first, 1_765_000_200, 300).unwrap();
        assert!(done.already_processed(&replayed.event_id));
        assert!(!done.mark_processed(&replayed.event_id, 1_765_000_200));
        assert_eq!(
            verify_webhook(secret, &body, &first, 1_765_000_301, 300),
            Err(WebhookSignatureError::Stale)
        );
        let later = 1_765_000_001 + DEFAULT_PROCESSED_KEEP_SECS + 1;
        assert!(done.mark_processed("evt_other", later));
        assert!(!done.already_processed(&a.event_id));
        assert_eq!(done.len(), 1);

        let path = std::env::temp_dir().join(format!(
            "xcr-processed-{}-{}",
            std::process::id(),
            new_event_id()
        ));
        done.save(&path).unwrap();
        let back = ProcessedWebhooks::load(&path, DEFAULT_PROCESSED_KEEP_SECS).unwrap();
        assert_eq!(back, done);
        let _ = std::fs::remove_file(&path);
        assert!(ProcessedWebhooks::load(&path, 1).unwrap().is_empty());

        let no_id = r#"{"event":"payment.settled"}"#;
        let sig = webhook_signature(secret, 1_765_000_000, no_id);
        assert_eq!(
            verify_webhook(secret, no_id, &sig, 1_765_000_000, 300),
            Err(WebhookSignatureError::NoEventId)
        );
        for bad in [
            r#"{"id":""}"#,
            r#"{"id":"a b"}"#,
            r#"{"id":"x"#,
            r#" {"id":"x"}"#,
        ] {
            assert_eq!(webhook_event_id(bad), None, "{bad}");
        }
        let mut tricky = event();
        tricky.memo = String::from(r#"","id":"evt_forged"#);
        let body = payment_event_json(&tricky, 1, "evt_real");
        assert_eq!(webhook_event_id(&body), Some("evt_real"));
        let with_v2 = format!("{},v2=abc", webhook_signature(secret, 1_765_000_000, &body));
        assert!(verify_webhook(secret, &body, &with_v2, 1_765_000_000, 300).is_ok());
    }

    #[test]
    fn webhook_urls_must_be_https_except_on_this_computer() {
        for ok in [
            "http://127.0.0.1:9000/hook",
            "http://127.8.9.10/hook",
            "http://localhost:3000/xcr?shop=1",
            "http://LOCALHOST/",
            "http://[::1]:8080/hook",
        ] {
            assert!(check_webhook_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com/hook",
            "http://192.168.1.20:8080/hook",
            "http://10.0.0.5/hook",
            "http://[2001:db8::1]/hook",
            "http://localhost.example.com/hook",
            "http://127.0.0.1.example.com/hook",
            "http://localhost@example.com/hook",
            "http://user:pw@127.0.0.1/hook",
            "ftp://example.com/hook",
            "HTTP://127.0.0.1/hook",
            "http://exa mple.com/hook",
            "https://example.com/\nhook",
            "https://example.com/hook#frag",
            "https://:443/hook",
            "https://example.com:0/hook",
            "https://example.com:99999/hook",
            "https://[::1/hook",
            "https://[::1]x/hook",
        ] {
            assert!(check_webhook_url(bad).is_err(), "{bad}");
        }
        let t = parse_webhook_url("https://shop.example:8443?x=1").unwrap();
        assert_eq!(
            (t.https, t.authority, t.host, t.port, t.path.as_str()),
            (true, "shop.example:8443", "shop.example", 8443, "/?x=1")
        );
        let t = parse_webhook_url("http://[::1]/h").unwrap();
        assert_eq!((t.host, t.port, t.authority), ("::1", 80, "[::1]"));
        assert!(t.is_loopback());
        assert_eq!(
            deliver("http://example.com/hook", "t=1,v1=00", "{}")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            curl_config_string(r#"{"a":"b\"c"}"#),
            r#""{\"a\":\"b\\\"c\"}""#
        );
        let stripped = curl_config_string("line1\r\noutput = \"/tmp/pwn\"\0");
        assert!(!stripped.contains('\r') && !stripped.contains('\n') && !stripped.contains('\0'));
        assert!(
            send_signed_webhook(
                "http://127.0.0.1:9/hook",
                "a-long-test-secret-0123456789",
                "{\n\"id\":\"evt_1\"\n}"
            )
            .is_err()
        );
    }

    #[test]
    fn https_webhooks_are_pinned_to_a_checked_address() {
        for bad in [
            "https://example.com/{a,b}",
            "https://example.com/[1-9]",
            "https://example.com/a\\b",
            "https://example.com/\"x",
            "https://example.com/caf\u{e9}",
            "https://ex[ample.com/",
            "https://169.254.169.254/latest",
            "https://[fe80::1]/hook",
            "https://0.0.0.0/hook",
            "https://[::ffff:169.254.169.254]/hook",
        ] {
            assert!(check_webhook_url(bad).is_err(), "{bad}");
        }
        let t = parse_webhook_url("https://[2001:db8::1]:8443/h?x=%5B1%5D").unwrap();
        assert_eq!((t.host, t.port), ("2001:db8::1", 8443));

        let ips = |v: &[&str]| -> Vec<IpAddr> { v.iter().map(|s| s.parse().unwrap()).collect() };
        assert_eq!(
            choose_webhook_address(ips(&["127.0.0.1", "10.0.0.1", "169.254.169.254"]), false),
            None
        );
        assert_eq!(
            choose_webhook_address(
                ips(&["2606:4700::1", "192.168.0.9", "93.184.215.14"]),
                false
            ),
            Some("93.184.215.14".parse().unwrap())
        );
        assert_eq!(
            choose_webhook_address(ips(&["::ffff:10.1.2.3", "2606:4700::1"]), false),
            Some("2606:4700::1".parse().unwrap())
        );
        assert_eq!(
            choose_webhook_address(ips(&["93.184.215.14", "::1"]), true),
            Some("::1".parse().unwrap())
        );
        for private in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public_address(private.parse().unwrap()), "{private}");
        }
        for public in [
            "1.1.1.1",
            "93.184.215.14",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_address(public.parse().unwrap()), "{public}");
        }
        let t = parse_webhook_url("https://10.0.0.5:8443/h").unwrap();
        assert_eq!(
            t.pinned_address().unwrap(),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
        let t = parse_webhook_url("https://169.254.169.254/h").unwrap();
        assert!(t.pinned_address().is_err());

        let args = curl_https_args();
        assert_eq!(args[0], "-q");
        for flag in [
            "--globoff",
            "--noproxy",
            "*",
            "--max-redirs",
            "--proto-redir",
            "--config",
        ] {
            assert!(args.contains(&flag), "{flag}");
        }
        let t = parse_webhook_url("https://shop.example:8443/hook").unwrap();
        let config = curl_https_config(
            "https://shop.example:8443/hook",
            &t,
            Some("2606:4700::1".parse().unwrap()),
            "t=1,v1=00",
            "{}",
        );
        assert!(
            config.contains("resolve = \"shop.example:8443:[2606:4700::1]\"\n"),
            "{config}"
        );
        assert!(config.contains("data-raw = \"{}\"\n"), "{config}");
        assert!(!config.contains("data-binary"), "{config}");
        // Literal IPv6 and IPv4 hosts must omit `resolve =`.
        let t_v6 = parse_webhook_url("https://[2606:4700::1]:8443/hook").unwrap();
        let cfg_v6 = curl_https_config(
            "https://[2606:4700::1]:8443/hook",
            &t_v6,
            Some("2606:4700::1".parse().unwrap()),
            "t=1,v1=00",
            "@/etc/passwd",
        );
        assert!(!cfg_v6.contains("resolve ="), "{cfg_v6}");
        assert!(cfg_v6.contains("data-raw = \"@/etc/passwd\""), "{cfg_v6}");
        let config = curl_https_config("https://shop.example/", &t, None, "s", "{}");
        assert!(!config.contains("resolve"));
    }

    #[test]
    fn curl_connects_to_the_pinned_address() {
        if Command::new("curl")
            .arg("--version")
            .stdout(Stdio::null())
            .status()
            .map_or(true, |s| !s.success())
        {
            eprintln!("skipped: no curl");
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; 5];
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.read_exact(&mut hello);
            hello[0]
        });
        let url = format!("https://localhost:{port}/hook");
        assert!(send_signed_webhook(&url, "a-long-test-secret-0123456789", "{}").is_err());
        assert_eq!(seen.join().unwrap(), 0x16);
    }
}
