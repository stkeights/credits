// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Dual-surface HTTP access control (`Endpoint`, origin/CSRF/DNS-rebinding/proxy defense).
//!
//! Zero upward dependencies: route classification accepts any caller-supplied classifier via
//! [`admit_with`], with [`endpoint`] and [`admit`] providing the default gateway surface policy.

use crate::server::Surface;

/// The kind of endpoint a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endpoint {
    /// For a shop's customers. `cors` says whether responses carry
    /// `Access-Control-Allow-Origin: *`.
    Shop { cors: bool },
    /// For the wallet's owner only.
    Wallet,
    /// A popup window (`GET /micropass`, `GET /login`) that other sites may open via top-level
    /// navigation, but never fetch or frame.
    Popup,
}

/// Configurable route classification table so callers can customize surface routes without
/// introducing upward crate dependencies in `xcr-http-kit`.
#[derive(Clone, Copy, Debug)]
pub struct RoutePolicy<'a> {
    pub shop_cors_gets: &'a [&'a str],
    pub shop_cors_posts: &'a [&'a str],
    pub shop_plain_gets: &'a [&'a str],
    pub shop_plain_posts: &'a [&'a str],
    pub popup_gets: &'a [&'a str],
}

const DEFAULT_SHOP_CORS_GETS: [&str; 11] = [
    "/embed/xcr-checkout.js",
    "/embed/xcr-micropass.js",
    "/api/invoice-uri",
    "/api/qr.svg",
    "/api/checkout-status",
    "/api/pay-button",
    "/api/receipt-key",
    "/api/reserves",
    "/api/402/challenge",
    "/api/402/verify",
    "/.well-known/xcr-pay.json",
];

const DEFAULT_SHOP_CORS_POSTS: [&str; 1] = ["/api/receipt"];

const DEFAULT_SHOP_PLAIN_GETS: [&str; 5] = [
    "/healthz",
    "/api/relay-status",
    "/api/402/stream/challenge",
    "/api/402/stream",
    "/api/402/stream/status",
];

const DEFAULT_SHOP_PLAIN_POSTS: [&str; 6] = [
    "/api/cover-fee",
    "/api/relay",
    "/api/402/stream/open",
    "/api/402/stream/voucher",
    "/api/402/stream",
    "/api/402/stream/close",
];

const DEFAULT_POPUP_GETS: [&str; 2] = ["/micropass", "/login"];

/// Default dual-surface route classification policy.
pub const DEFAULT_ROUTE_POLICY: RoutePolicy<'static> = RoutePolicy {
    shop_cors_gets: &DEFAULT_SHOP_CORS_GETS,
    shop_cors_posts: &DEFAULT_SHOP_CORS_POSTS,
    shop_plain_gets: &DEFAULT_SHOP_PLAIN_GETS,
    shop_plain_posts: &DEFAULT_SHOP_PLAIN_POSTS,
    popup_gets: &DEFAULT_POPUP_GETS,
};

impl RoutePolicy<'_> {
    /// Classifies `(method, path)` into an [`Endpoint`].
    pub fn classify(&self, method: &str, path: &str) -> Endpoint {
        match method {
            "GET" if self.shop_cors_gets.contains(&path) => Endpoint::Shop { cors: true },
            "GET" if self.popup_gets.contains(&path) => Endpoint::Popup,
            "GET" if self.shop_plain_gets.contains(&path) => Endpoint::Shop { cors: false },
            "POST" if self.shop_cors_posts.contains(&path) => Endpoint::Shop { cors: true },
            "POST" if self.shop_plain_posts.contains(&path) => Endpoint::Shop { cors: false },
            _ => Endpoint::Wallet,
        }
    }
}

/// Sorts a request into a shop, popup, or wallet endpoint under [`DEFAULT_ROUTE_POLICY`].
///
/// # Examples
///
/// ```
/// use xcr_http_kit::http_guard::{Endpoint, endpoint};
///
/// assert_eq!(endpoint("GET", "/healthz"), Endpoint::Shop { cors: false });
/// assert_eq!(endpoint("GET", "/api/invoice-uri"), Endpoint::Shop { cors: true });
/// assert_eq!(endpoint("POST", "/api/shutdown"), Endpoint::Wallet);
/// ```
pub fn endpoint(method: &str, path: &str) -> Endpoint {
    DEFAULT_ROUTE_POLICY.classify(method, path)
}

/// Decides whether a request may be served using a custom classifier.
pub fn admit_with(
    surface: Surface,
    method: &str,
    path: &str,
    raw_http: &str,
    peer_ip: std::net::IpAddr,
    classify: impl FnOnce(&str, &str) -> Endpoint,
) -> Result<Endpoint, (&'static str, &'static str)> {
    let peer_ip = peer_ip.to_canonical();
    let kind = classify(method, path);
    match (surface, kind) {
        (Surface::Public, Endpoint::Shop { .. }) => Ok(kind),
        (Surface::Public, Endpoint::Wallet | Endpoint::Popup) => {
            Err(("404 Not Found", "not found"))
        }
        (Surface::Wallet, Endpoint::Popup) => {
            match refuse_popup_request_from(raw_http, Some(peer_ip)) {
                Some(why) => Err(("403 Forbidden", why)),
                None => Ok(kind),
            }
        }
        (Surface::Wallet, Endpoint::Shop { .. } | Endpoint::Wallet) => {
            match refuse_wallet_request_from(raw_http, Some(peer_ip)) {
                Some(why) => Err(("403 Forbidden", why)),
                None => Ok(kind),
            }
        }
    }
}

/// Decides whether a request may be served at all under [`DEFAULT_ROUTE_POLICY`].
pub fn admit(
    surface: Surface,
    method: &str,
    path: &str,
    raw_http: &str,
    peer_ip: std::net::IpAddr,
) -> Result<Endpoint, (&'static str, &'static str)> {
    admit_with(surface, method, path, raw_http, peer_ip, endpoint)
}

/// Extra response headers for `endpoint` served on `surface`. Only the public listener ever
/// sends `Access-Control-Allow-Origin`.
pub fn response_headers(surface: Surface, endpoint: Endpoint) -> &'static str {
    match (surface, endpoint) {
        (Surface::Public, Endpoint::Shop { cors: true }) => {
            "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        }
        (_, Endpoint::Shop { .. }) => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        }
        (_, Endpoint::Wallet) => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; media-src 'self' mediastream: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nReferrer-Policy: no-referrer\r\n"
        }
        (_, Endpoint::Popup) => {
            "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nReferrer-Policy: no-referrer\r\n"
        }
    }
}

/// The value of header `name` in a raw HTTP request, trimmed.
pub fn header<'a>(raw_http: &'a str, name: &str) -> Option<&'a str> {
    let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// True if the request comes from a web page on another site.
pub fn cross_site(raw_http: &str) -> bool {
    if let Some(site) = header(raw_http, "sec-fetch-site")
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return true;
    }
    let Some(origin) = header(raw_http, "origin") else {
        return false;
    };
    let Some(host) = header(raw_http, "host") else {
        return true;
    };
    let canon_host = canonicalize_authority(host);
    let own = |scheme: &str| {
        let Some(rest) = origin
            .get(..scheme.len())
            .filter(|p| p.eq_ignore_ascii_case(scheme))
            .and_then(|_| origin.get(scheme.len()..))
        else {
            return false;
        };
        rest.eq_ignore_ascii_case(host)
            || canonicalize_authority(rest).eq_ignore_ascii_case(&canon_host)
    };
    !(own("http://") || own("https://"))
}

fn canonicalize_authority(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((v6_str, tail)) = rest.split_once(']')
        && let Ok(v6) = v6_str.parse::<std::net::Ipv6Addr>()
    {
        return match v6.to_canonical() {
            std::net::IpAddr::V4(v4) => format!("{v4}{tail}"),
            std::net::IpAddr::V6(v6_c) => format!("[{v6_c}]{tail}"),
        };
    }
    authority.to_owned()
}

/// True if the `Host` header is exactly `127.0.0.1`, `[::1]`, or `localhost` once an optional
/// port is removed.
///
/// `localhost` ignores ASCII case. No other spelling is this computer: not the rest of
/// `127.0.0.0/8`, not another writing of `::1`, and not a name that only contains, starts with,
/// or ends with one of those (`127.0.0.1.attacker.com`).
pub fn host_is_local(raw_http: &str) -> bool {
    let Some(host) = header(raw_http, "host") else {
        return false;
    };
    let Some(name) = host_without_port(host) else {
        return false;
    };
    name == "127.0.0.1" || name == "[::1]" || name.eq_ignore_ascii_case("localhost")
}

/// `host` with one trailing `:port` removed. Bracketed IPv6 keeps its brackets. An empty host
/// or a port that is not 1 to 5 digits is rejected.
fn host_without_port(host: &str) -> Option<&str> {
    if host.is_empty() {
        return None;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let (inside, tail) = rest.split_once(']')?;
        if tail.is_empty() {
            return Some(host);
        }
        let port = tail.strip_prefix(':')?;
        if !is_port(port) || inside.is_empty() {
            return None;
        }
        return Some(&host[..inside.len() + 2]);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if is_port(port) && !name.is_empty() => Some(name),
        Some(_) => None,
        None => Some(host),
    }
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

const PROXY_HEADERS: [&str; 10] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "via",
    "cf-connecting-ip",
    "true-client-ip",
    "fastly-client-ip",
];

/// True if the request says it was passed on by a proxy.
pub fn came_through_a_proxy(raw_http: &str) -> bool {
    PROXY_HEADERS.iter().any(|h| header(raw_http, h).is_some())
}

/// Whether a request on the wallet listener must be refused.
pub fn refuse_wallet_request_from(
    raw_http: &str,
    peer_ip: Option<std::net::IpAddr>,
) -> Option<&'static str> {
    if let Some(ip) = peer_ip
        && !ip.to_canonical().is_loopback()
    {
        return Some(
            "Wallet owner endpoints only accept loopback connections on this machine (127.0.0.1 / ::1).",
        );
    }
    if !host_is_local(raw_http) {
        return Some(
            "The wallet answers only at loopback or localhost, for example http://127.0.0.1:8080.",
        );
    }
    if came_through_a_proxy(raw_http) {
        return Some(PROXIED);
    }
    if cross_site(raw_http) {
        return Some("Only the wallet's own page can use this. Other websites can't.");
    }
    None
}

const PROXIED: &str = "The wallet is not served through a proxy. Open it on this computer at its own address (--wallet-http), and point the proxy at the public address (--http).";

/// Whether a request for a popup window ([`Endpoint::Popup`]) must be refused.
pub fn refuse_popup_request_from(
    raw_http: &str,
    peer_ip: Option<std::net::IpAddr>,
) -> Option<&'static str> {
    if let Some(ip) = peer_ip
        && !ip.to_canonical().is_loopback()
    {
        return Some("The wallet answers only on this machine (127.0.0.1 / ::1).");
    }
    if !host_is_local(raw_http) {
        return Some(
            "The wallet answers only at loopback or localhost, for example http://127.0.0.1:8080.",
        );
    }
    if came_through_a_proxy(raw_http) {
        return Some(PROXIED);
    }
    if !cross_site(raw_http) {
        return None;
    }
    let is = |name: &str, want: &str| {
        header(raw_http, name).is_some_and(|v| v.eq_ignore_ascii_case(want))
    };
    if header(raw_http, "origin").is_none()
        && is("sec-fetch-mode", "navigate")
        && is("sec-fetch-dest", "document")
    {
        return None;
    }
    Some("Other websites can open the wallet's micropass window, but not load it any other way.")
}

/// True if the request carries this session's `X-XCR-CSRF` header, or `X-XCR-Token` when the
/// CSRF header is absent, and that value matches `expected`.
///
/// Both values are compared with `xcr_crypto::ct_eq_slice` when both headers are present. A
/// CSRF value that does not match fails the check even if `X-XCR-Token` is the right token:
/// the token header only stands in for a missing CSRF header.
pub fn has_session_token(raw_http: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let expected = expected.as_bytes();
    let csrf = header(raw_http, "x-xcr-csrf");
    let token = header(raw_http, "x-xcr-token");
    let csrf_eq =
        csrf.is_some_and(|presented| xcr_crypto::ct_eq_slice(presented.as_bytes(), expected));
    let token_eq =
        token.is_some_and(|presented| xcr_crypto::ct_eq_slice(presented.as_bytes(), expected));
    // Observe both results so a match on one header cannot skip the other compare.
    let _ = std::hint::black_box((csrf_eq, token_eq));
    if csrf.is_some() { csrf_eq } else { token_eq }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &str) -> String {
        format!("GET /api/backup HTTP/1.1\r\n{headers}\r\n")
    }

    #[test]
    fn only_listed_customer_endpoints_are_shop_endpoints() {
        for p in DEFAULT_SHOP_CORS_GETS {
            assert_eq!(endpoint("GET", p), Endpoint::Shop { cors: true }, "{p}");
            assert_eq!(endpoint("POST", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(
            endpoint("POST", "/api/receipt"),
            Endpoint::Shop { cors: true }
        );
        assert_eq!(endpoint("GET", "/api/receipt"), Endpoint::Wallet);
        for (m, p) in [
            ("GET", "/healthz"),
            ("POST", "/api/cover-fee"),
            ("POST", "/api/relay"),
            ("GET", "/api/relay-status"),
        ] {
            assert_eq!(endpoint(m, p), Endpoint::Shop { cors: false }, "{m} {p}");
        }
        assert_eq!(endpoint("POST", "/healthz"), Endpoint::Wallet);
        for p in [
            "/api/402/stream/challenge",
            "/api/402/stream",
            "/api/402/stream/status",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Shop { cors: false }, "{p}");
        }
        for p in [
            "/api/402/stream/open",
            "/api/402/stream/voucher",
            "/api/402/stream",
            "/api/402/stream/close",
        ] {
            assert_eq!(endpoint("POST", p), Endpoint::Shop { cors: false }, "{p}");
        }
        assert_eq!(endpoint("GET", "/api/402/stream/open"), Endpoint::Wallet);
        assert_eq!(endpoint("GET", "/api/relay"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relay-status"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/relayx"), Endpoint::Wallet);
        for p in [
            "/",
            "/api/backup",
            "/api/export-mnemonic",
            "/api/state",
            "/api/history",
            "/api/contacts",
            "/api/subs",
            "/api/receipts",
            "/api/light-verify",
            "/rpc",
            "/api/checkout-status/",
            "/API/STATE",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(endpoint("GET", "/micropass"), Endpoint::Popup);
        assert_eq!(endpoint("GET", "/login"), Endpoint::Popup);
        assert_eq!(endpoint("POST", "/login"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/api/login"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/micropass"), Endpoint::Wallet);
        for p in [
            "/api/micropass/request",
            "/api/micropass/confirm",
            "/api/micropass/site",
            "/api/micropass/sites",
        ] {
            assert_eq!(endpoint("GET", p), Endpoint::Wallet, "{p}");
            assert_eq!(endpoint("POST", p), Endpoint::Wallet, "{p}");
        }
        assert_eq!(endpoint("OPTIONS", "/rpc"), Endpoint::Wallet);
        assert_eq!(endpoint("POST", "/mcp"), Endpoint::Wallet);
        for surface in [Surface::Public, Surface::Wallet] {
            let popup = response_headers(surface, Endpoint::Popup);
            assert!(!popup.contains("Access-Control"));
            assert!(popup.contains("frame-ancestors 'none'"));
            let wallet_hdrs = response_headers(surface, Endpoint::Wallet);
            assert!(!wallet_hdrs.contains("Access-Control"));
            assert!(wallet_hdrs.contains("X-Frame-Options: DENY"));
            assert!(wallet_hdrs.contains("Content-Security-Policy:"));
            assert!(wallet_hdrs.contains("frame-ancestors 'none'"));
            assert!(
                !response_headers(surface, Endpoint::Shop { cors: false })
                    .contains("Access-Control")
            );
        }
        let cors = Endpoint::Shop { cors: true };
        assert!(response_headers(Surface::Public, cors).contains("Access-Control-Allow-Origin: *"));
        assert!(!response_headers(Surface::Wallet, cors).contains("Access-Control"));
    }

    fn owner_lookalikes() -> Vec<String> {
        let mut out = vec![String::new()];
        for host in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "127.0.0.1",
        ] {
            let h = format!("Host: {host}\r\n");
            out.push(h.clone());
            out.push(format!("{h}Sec-Fetch-Site: same-origin\r\n"));
            out.push(format!("{h}Sec-Fetch-Site: none\r\n"));
            out.push(format!(
                "{h}Origin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nX-XCR-CSRF: 00000000000000000000000000000000\r\n"
            ));
        }
        out
    }

    #[test]
    fn the_public_listener_has_no_route_to_the_wallet_whatever_the_request_says() {
        let wallet_routes = [
            ("GET", "/"),
            ("GET", "/api/state"),
            ("GET", "/api/history"),
            ("GET", "/api/contacts"),
            ("GET", "/api/receipts"),
            ("GET", "/api/subs"),
            ("GET", "/api/backup"),
            ("GET", "/api/light-verify"),
            ("GET", "/api/micropass/sites"),
            ("GET", "/micropass"),
            ("POST", "/rpc"),
            ("POST", "/mcp"),
            ("POST", "/api/pay"),
            ("POST", "/api/pay-multi"),
            ("POST", "/api/backup"),
            ("POST", "/api/export-mnemonic"),
            ("POST", "/api/recover"),
            ("POST", "/api/wallet/unlock"),
            ("POST", "/api/wallet/lock"),
            ("POST", "/api/cold/sign"),
            ("POST", "/api/multisig/sign"),
            ("POST", "/api/shamir/split"),
            ("POST", "/api/htlc/lock"),
            ("POST", "/api/refund"),
            ("POST", "/api/voucher/create"),
            ("POST", "/api/micropass/confirm"),
            ("POST", "/api/shutdown"),
            ("OPTIONS", "/rpc"),
            ("GET", "/no/such/path"),
            ("DELETE", "/api/invoice-uri"),
        ];
        for peer in ["127.0.0.1", "::1", "203.0.113.9"] {
            let peer = peer.parse().unwrap();
            for headers in owner_lookalikes() {
                for (method, path) in wallet_routes {
                    let raw = format!("{method} {path} HTTP/1.1\r\n{headers}\r\n");
                    assert_eq!(
                        admit(Surface::Public, method, path, &raw, peer),
                        Err(("404 Not Found", "not found")),
                        "{method} {path} from {peer} with {headers:?}"
                    );
                }
            }
        }
        let anyone = "203.0.113.9".parse().unwrap();
        let raw = "GET /api/invoice-uri HTTP/1.1\r\nHost: shop.example\r\nOrigin: https://blog.example\r\nSec-Fetch-Site: cross-site\r\nX-Forwarded-For: 198.51.100.4\r\n\r\n";
        for p in DEFAULT_SHOP_CORS_GETS
            .iter()
            .chain(&DEFAULT_SHOP_PLAIN_GETS)
        {
            assert!(admit(Surface::Public, "GET", p, raw, anyone).is_ok(), "{p}");
        }
        for p in DEFAULT_SHOP_CORS_POSTS
            .iter()
            .chain(&DEFAULT_SHOP_PLAIN_POSTS)
        {
            assert!(
                admit(Surface::Public, "POST", p, raw, anyone).is_ok(),
                "{p}"
            );
        }
    }

    #[test]
    fn the_wallet_listener_serves_this_computer_only_and_never_through_a_proxy() {
        let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let h = "Host: 127.0.0.1:8081\r\n";
        let admit_get = |path: &str, headers: &str, peer| {
            let raw = format!("GET {path} HTTP/1.1\r\n{headers}\r\n");
            admit(Surface::Wallet, "GET", path, &raw, peer)
        };
        for path in [
            "/",
            "/api/state",
            "/api/qr.svg",
            "/api/invoice-uri",
            "/micropass",
        ] {
            assert!(admit_get(path, h, local).is_ok(), "{path}");
            let same = format!("{h}Sec-Fetch-Site: same-origin\r\n");
            assert!(admit_get(path, &same, local).is_ok(), "{path}");
        }
        let other_site =
            format!("{h}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n");
        for path in [
            "/",
            "/api/state",
            "/api/qr.svg",
            "/api/invoice-uri",
            "/api/receipt-key",
        ] {
            assert_eq!(
                admit_get(path, &other_site, local).map_err(|e| e.0),
                Err("403 Forbidden"),
                "{path}"
            );
        }
        assert!(admit_get("/api/state", "Host: evil.example:8081\r\n", local).is_err());
        assert!(admit_get("/api/qr.svg", "Host: shop.example\r\n", local).is_err());
        assert!(admit_get("/api/state", h, "192.168.1.9".parse().unwrap()).is_err());
        for proxy_header in [
            "X-Forwarded-For: 203.0.113.9",
            "x-forwarded-for: 203.0.113.9",
            "X-Forwarded-Host: shop.example",
            "X-Forwarded-Proto: https",
            "X-Forwarded-Port: 443",
            "X-Real-IP: 203.0.113.9",
            "Forwarded: for=203.0.113.9;proto=https",
            "Via: 1.1 proxy",
            "CF-Connecting-IP: 203.0.113.9",
            "True-Client-IP: 203.0.113.9",
            "Fastly-Client-IP: 203.0.113.9",
        ] {
            for path in ["/", "/api/state", "/api/qr.svg", "/micropass"] {
                let err = admit_get(path, &format!("{h}{proxy_header}\r\n"), local).unwrap_err();
                assert_eq!(err.0, "403 Forbidden", "{proxy_header} {path}");
                assert!(err.1.contains("proxy"), "{proxy_header} {path}");
            }
        }
    }

    #[test]
    fn other_sites_are_cross_site_and_the_wallet_page_is_not() {
        let h = "Host: 127.0.0.1:8080\r\n";
        assert!(!cross_site(&req(h)));
        assert!(!cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: same-origin\r\n"
        ))));
        assert!(!cross_site(&req(&format!("{h}Sec-Fetch-Site: none\r\n"))));
        assert!(!cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:8080\r\nSec-Fetch-Site: same-origin\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: cross-site\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Sec-Fetch-Site: same-site\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Origin: https://evil.example\r\n"
        ))));
        assert!(cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:3000\r\n"
        ))));
        assert!(cross_site(&req(&format!("{h}Origin: null\r\n"))));
        assert!(cross_site(&req("Origin: http://127.0.0.1:8080\r\n")));
        assert!(cross_site(&req(&format!(
            "{h}Origin: http://127.0.0.1:8080.evil.example\r\n"
        ))));
    }

    #[test]
    fn the_micropass_window_can_be_opened_from_another_site_but_not_fetched_or_framed() {
        let popup = |headers: &str| {
            refuse_popup_request_from(
                &format!("GET /micropass HTTP/1.1\r\n{headers}\r\n"),
                Some("127.0.0.1".parse().unwrap()),
            )
        };
        let h = "Host: 127.0.0.1:8080\r\n";
        assert!(popup(h).is_none());
        assert!(popup(&format!("{h}Sec-Fetch-Site: none\r\n")).is_none());
        assert!(popup(&format!("{h}Sec-Fetch-Site: same-origin\r\n")).is_none());
        assert!(
            popup(&format!(
                "{h}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
            ))
            .is_none()
        );
        for (mode, dest) in [
            ("cors", "empty"),
            ("no-cors", "empty"),
            ("navigate", "iframe"),
            ("navigate", "frame"),
            ("navigate", "embed"),
            ("no-cors", "script"),
            ("no-cors", "image"),
        ] {
            assert!(
                popup(&format!(
                    "{h}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: {mode}\r\nSec-Fetch-Dest: {dest}\r\n"
                ))
                .is_some(),
                "{mode} {dest}"
            );
        }
        assert!(popup(&format!("{h}Origin: https://evil.example\r\n")).is_some());
        assert!(
            popup(&format!(
                "{h}Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
            ))
            .is_some()
        );
        assert!(popup("Host: evil.example:8080\r\n").is_some());
        assert!(
            refuse_popup_request_from(
                &format!("GET /micropass HTTP/1.1\r\n{h}\r\n"),
                Some("192.168.1.9".parse().unwrap()),
            )
            .is_some()
        );
    }

    #[test]
    fn host_must_be_strictly_loopback_or_localhost() {
        for ok in [
            "127.0.0.1:8080",
            "127.0.0.1",
            "[::1]:8080",
            "[::1]",
            "localhost:8080",
            "LOCALHOST",
            "LocalHost:8080",
            "localhost",
        ] {
            assert!(host_is_local(&req(&format!("Host: {ok}\r\n"))), "{ok}");
        }
        for bad in [
            "8.8.8.8:8080",
            "8.8.8.8",
            "192.168.1.20:8080",
            "10.0.0.1:8080",
            "[2001:db8::1]:8080",
            "[2606:4700:4700::1111]",
            "[::]:8080",
            "0.0.0.0:8080",
            "wallet.localhost:8080",
            "evil.example:8080",
            "evil.example",
            "127.0.0.1.evil.example:8080",
            "127.0.0.1.attacker.com",
            "127.0.0.1.attacker.com:80",
            "127.0.0.2",
            "127.0.0.2:8080",
            "127.0.0.10",
            "127.8.9.10:8080",
            "127.255.255.254",
            "[0:0:0:0:0:0:0:1]",
            "[0:0:0:0:0:0:0:1]:8080",
            "[::01]",
            "[::01]:8080",
            "[::ffff:127.0.0.1]",
            "[::ffff:127.0.0.1]:8080",
            "localhost.evil.example",
            "localhost.attacker.com",
            "attacker.localhost",
            "notlocalhost",
            "localhostx",
            "xlocalhost",
            "localhost.",
            "localhost.:8080",
            "127.0.0.1.",
            "127.0.0.1.:8080",
            "localhost:99999999",
            "localhost:80a",
            "evil.example@127.0.0.1:8080",
            "127.0.0.1:8080@evil.example",
            "127.1",
            "0x7f.0.0.1",
            "2130706433",
            "::1",
            "[::1]:",
            "[::1]:8080:1",
            "[::ffff:8.8.8.8]:8080",
            "127.0.0.1:80:80",
            "127.0.0.1:",
            "[::1]x",
            "[nonsense]:8080",
            "",
        ] {
            assert!(!host_is_local(&req(&format!("Host: {bad}\r\n"))), "{bad}");
        }
        assert!(!host_is_local(&req("")));
    }

    #[test]
    fn session_token_accepts_x_xcr_csrf_and_x_xcr_token() {
        assert!(has_session_token(&req("X-XCR-CSRF: abc123\r\n"), "abc123"));
        assert!(has_session_token(&req("X-XCR-Token: abc123\r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: abc124\r\n"), "abc123"));
        assert!(!has_session_token(
            &req("X-XCR-Token: abc124\r\n"),
            "abc123"
        ));
        assert!(!has_session_token(&req(""), "abc123"));
        assert!(has_session_token(&req("x-xcr-csrf: abc123\r\n"), "abc123"));
        assert!(has_session_token(&req("X-Xcr-Token:abc123\r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: abc12\r\n"), "abc123"));
        assert!(!has_session_token(
            &req("X-XCR-CSRF: abc1234\r\n"),
            "abc123"
        ));
        assert!(!has_session_token(&req("X-XCR-CSRF: \r\n"), "abc123"));
        assert!(!has_session_token(&req("X-XCR-CSRF: \r\n"), ""));
    }

    #[test]
    fn the_access_checks_read_header_names_in_any_case() {
        let local = Some("127.0.0.1".parse().unwrap());
        for (host, site, origin) in [
            ("Host", "Sec-Fetch-Site", "Origin"),
            ("host", "sec-fetch-site", "origin"),
            ("HOST", "SEC-FETCH-SITE", "ORIGIN"),
            ("hOsT", "sEc-FeTcH-sItE", "oRiGiN"),
        ] {
            let h = format!("{host}: 127.0.0.1:8080\r\n");
            assert!(host_is_local(&req(&h)), "{host}");
            assert!(refuse_wallet_request_from(&req(&h), local).is_none());
            assert!(
                cross_site(&req(&format!("{h}{site}: cross-site\r\n"))),
                "{site}"
            );
            assert!(
                cross_site(&req(&format!("{h}{origin}: https://evil.example\r\n"))),
                "{origin}"
            );
            assert!(
                refuse_wallet_request_from(&req(&format!("{h}{site}: CROSS-SITE\r\n")), local)
                    .is_some()
            );
            assert!(
                !cross_site(&req(&format!("{h}{origin}: HTTP://127.0.0.1:8080\r\n"))),
                "{origin}"
            );
        }
    }

    #[test]
    fn csrf_mismatch_fails() {
        let expected = "0123456789abcdef0123456789abcdef";
        let mut flipped = expected.to_owned();
        flipped.replace_range(0..1, "1");
        assert_eq!(flipped.len(), expected.len());
        assert_ne!(flipped, expected);

        for name in ["X-XCR-CSRF", "X-XCR-Token", "x-xcr-csrf", "x-xcr-token"] {
            let good = req(&format!("Host: 127.0.0.1\r\n{name}: {expected}\r\n"));
            let bad = req(&format!("Host: 127.0.0.1\r\n{name}: {flipped}\r\n"));
            assert!(has_session_token(&good, expected), "{name}");
            assert!(crate::check_csrf_request_allowed(&good, expected), "{name}");
            assert!(!has_session_token(&bad, expected), "{name}");
            assert!(!crate::check_csrf_request_allowed(&bad, expected), "{name}");
        }
        assert!(!has_session_token(
            &req(&format!("X-XCR-CSRF: {expected}ff\r\n")),
            expected
        ));
        assert!(!has_session_token(
            &req(&format!(
                "X-XCR-CSRF: {flipped}\r\nX-XCR-Token: {expected}\r\n"
            )),
            expected
        ));
        assert!(has_session_token(
            &req(&format!(
                "X-XCR-CSRF: {expected}\r\nX-XCR-Token: {flipped}\r\n"
            )),
            expected
        ));
        let cross = req(&format!(
            "Host: 127.0.0.1\r\nOrigin: https://evil.example\r\nX-XCR-CSRF: {expected}\r\n"
        ));
        assert!(has_session_token(&cross, expected));
        assert!(!crate::check_csrf_request_allowed(&cross, expected));
    }

    #[test]
    fn lookalike_host_fails_and_exact_loopback_names_pass() {
        let local = Some("127.0.0.1".parse().unwrap());
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:8080",
            "localhost",
            "localhost:8080",
            "LOCALHOST",
        ] {
            let raw = req(&format!("Host: {ok}\r\n"));
            assert!(host_is_local(&raw), "{ok}");
            assert!(refuse_wallet_request_from(&raw, local).is_none(), "{ok}");
        }
        for bad in [
            "127.0.0.1.attacker.com",
            "127.0.0.1.attacker.com:443",
            "attacker.127.0.0.1",
            "x127.0.0.1",
            "127.0.0.1x",
            "127.0.0.10",
            "127.0.0.2",
            "localhost.attacker.com",
            "attacker.localhost",
            "notlocalhost",
            "localhostx",
            "[::1].attacker.com",
            "[::ffff:127.0.0.1]",
            "[0:0:0:0:0:0:0:1]",
        ] {
            let raw = req(&format!("Host: {bad}\r\n"));
            assert!(!host_is_local(&raw), "{bad}");
            assert!(refuse_wallet_request_from(&raw, local).is_some(), "{bad}");
        }
    }
}
