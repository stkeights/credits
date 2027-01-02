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

//! The one place the wallet talks HTTP. Chain clients are written against [`Transport`], so
//! tests drive them with canned replies and the apps supply [`HttpsTransport`].

use std::time::Duration;

/// Replies larger than this are refused: nothing the wallet asks for comes close.
pub const MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetError {
    /// The address is not `https://`, or is plain `http://` to somewhere other than this
    /// device or the local network.
    InsecureUrl,
    /// Could not connect, the connection failed, or it timed out.
    Unreachable(String),
    /// The server said to slow down. `retry_after` is how many seconds it asked for.
    RateLimited { retry_after: Option<u64> },
    /// Any other HTTP status that is not a success.
    Status(u16),
    /// The reply was not what this kind of server sends.
    BadReply(String),
    /// The server understood and refused, with its own code and message.
    Rpc { code: i64, message: String },
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::InsecureUrl => f.write_str("the server address must start with https://"),
            NetError::Unreachable(why) => write!(f, "could not reach the server ({why})"),
            NetError::RateLimited { .. } => f.write_str("the server is busy, try again shortly"),
            NetError::Status(code) => write!(f, "the server answered with HTTP {code}"),
            NetError::BadReply(why) => write!(f, "unexpected reply from the server ({why})"),
            NetError::Rpc { message, .. } => write!(f, "the server refused: {message}"),
        }
    }
}

impl std::error::Error for NetError {}

/// A successful (2xx) reply body.
pub type Body = Vec<u8>;

pub trait Transport: Send + Sync {
    fn get(&self, url: &str) -> Result<Body, NetError>;
    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Body, NetError>;

    /// Waits before asking a busy server again. Tests replace it so they don't wait.
    fn pause(&self, seconds: u64) {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
}

/// Whether the wallet may send a request to `url`. Public HTTPS endpoints must resolve to a
/// public host (never `localhost`, private/link-local/loopback IPs, IPv4-mapped IPv6, or `@`
/// userinfo); plain HTTP is allowed only to `localhost` or private LAN addresses (excluding
/// `169.254.0.0/16` and `fe80::/10` link-local metadata endpoints) for a home node.
///
/// ```
/// use xcr_multichain::net::transport::url_is_allowed;
///
/// assert!(url_is_allowed("https://mempool.space/api"));
/// assert!(url_is_allowed("http://127.0.0.1:8332"));
/// assert!(!url_is_allowed("http://mempool.space/api"));
/// assert!(!url_is_allowed("https://169.254.169.254/latest/meta-data/"));
/// ```
pub fn url_is_allowed(url: &str) -> bool {
    if url.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\') {
        return false;
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Credentials in a URL are never needed here and make the host ambiguous.
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, bracketed) = if let Some(v6_rest) = authority.strip_prefix('[') {
        let Some((v6_host, after)) = v6_rest.split_once(']') else {
            return false;
        };
        if !after.is_empty()
            && !after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
        {
            return false;
        }
        (v6_host, true)
    } else {
        if authority.contains(']') {
            return false;
        }
        match authority.split_once(':') {
            Some((h, port)) => {
                if port.contains(':') || !port.parse::<u16>().is_ok_and(|n| n > 0) {
                    return false;
                }
                (h, false)
            }
            None => (authority, false),
        }
    };
    if host.is_empty() {
        return false;
    }
    if is_https {
        if host.eq_ignore_ascii_case("localhost")
            || host.to_ascii_lowercase().ends_with(".localhost")
        {
            return false;
        }
        if bracketed {
            return host
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| !is_non_public_ipv6(ip));
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return match ip {
                std::net::IpAddr::V4(v4) => !is_non_public_ipv4(v4),
                std::net::IpAddr::V6(_) => false,
            };
        }
        return !host.starts_with('.')
            && !host.ends_with('.')
            && !host.contains("..")
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            && host
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
    }
    if bracketed {
        return host.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| {
            ip.to_ipv4_mapped().is_none()
                && (ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00)
        });
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_private())
}

fn is_non_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn is_non_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
    ip.to_ipv4_mapped().is_some()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        || (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// HTTPS through rustls with the `ring` crypto provider, trusting the Mozilla root certificates.
pub struct HttpsTransport {
    agent: ureq::Agent,
}

impl HttpsTransport {
    pub fn new() -> Self {
        // `rustls 0.23.48` marks the `ring` provider deprecated due to lack of PQ key exchange;
        // this HTTPS transport only queries public external-chain RPC/Esplora/price endpoints and
        // never carries wallet keys, and using `ring` eliminates the dual C/asm `aws-lc-sys`+`cmake`
        // TLS stack.
        #[allow(deprecated)]
        let crypto = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::WebPki)
            .unversioned_rustls_crypto_provider(crypto)
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls_config)
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_connect(Some(Duration::from_secs(8)))
            // Statuses are handled here, so a 429 can carry its Retry-After.
            .http_status_as_error(false)
            // A redirect could move a request to a host the user did not choose.
            .max_redirects(0)
            .user_agent("credits-wallet")
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }

    fn finish(
        result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Body, NetError> {
        let mut response = result.map_err(|e| NetError::Unreachable(e.to_string()))?;
        let status = response.status().as_u16();
        if status == 429 {
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok());
            return Err(NetError::RateLimited { retry_after });
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY_BYTES)
            .read_to_vec()
            .map_err(|e| NetError::BadReply(e.to_string()))?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        // Esplora explains a refused broadcast in the body of a 400.
        if status == 400
            && !body.is_empty()
            && body.len() < 512
            && let Ok(text) = String::from_utf8(body)
        {
            return Err(NetError::Rpc {
                code: 400,
                message: text.trim().to_owned(),
            });
        }
        Err(NetError::Status(status))
    }
}

impl Default for HttpsTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for HttpsTransport {
    fn get(&self, url: &str) -> Result<Body, NetError> {
        if !url_is_allowed(url) {
            return Err(NetError::InsecureUrl);
        }
        Self::finish(self.agent.get(url).call())
    }

    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Body, NetError> {
        if !url_is_allowed(url) {
            return Err(NetError::InsecureUrl);
        }
        Self::finish(
            self.agent
                .post(url)
                .header("content-type", content_type)
                .send(body),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_local_http() {
        for ok in [
            "https://mempool.space/api",
            "http://localhost:8332",
            "http://127.0.0.1:3000/api",
            "http://192.168.1.20:50001",
            "http://10.0.0.5",
            "http://[::1]:8545",
            "http://[fd12:3456::1]:8545/",
        ] {
            assert!(url_is_allowed(ok), "{ok}");
        }
        for bad in [
            "http://mempool.space/api",
            "http://8.8.8.8/",
            "http://localhost@evil.example/",
            "https://user@evil.example/api",
            "https://user:pass@mempool.space/api",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]:8545/",
            "https://[fe80::1]:8545/",
            "https://127.0.0.1:8545/",
            "https://localhost:8545/",
            "https://192.168.1.1/",
            "https://10.0.0.1/",
            "https://[::1]:8545/",
            "https://[fd12:3456::1]:8545/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:127.0.0.1]/",
            "http://[::ffff:8.8.8.8]/",
            "http://127.0.0.1.evil.example/",
            "ftp://127.0.0.1/",
            "https://",
            "mempool.space",
            "",
        ] {
            assert!(!url_is_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn insecure_urls_are_refused_before_any_request() {
        let t = HttpsTransport::new();
        assert_eq!(t.get("http://example.com/"), Err(NetError::InsecureUrl));
        assert_eq!(
            t.post("http://example.com/", "text/plain", b"x"),
            Err(NetError::InsecureUrl)
        );
    }

    #[test]
    fn ring_crypto_provider_builds_tls_client_config() {
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports TLS 1.2 and TLS 1.3")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(cfg.enable_sni);
    }
}
