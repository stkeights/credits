// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Operator authentication (`OperatorToken`, one-time login launcher, `HttpOnly; SameSite=Strict`
//! session cookie, and network-scoped sidecar token paths).

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{ct_eq_slice, os_random_32, zeroize_bytes};
use xcr_primitives::Hash32;
use xcr_sdk::owner_only::{read_owner_only_file, write_owner_only_file};

/// Network-scoped sidecar path alongside `wallet`, matching `xcr_wallet::sidecar_path_for_network`
/// without pulling `xcr-wallet` into keyless crates.
pub fn sidecar_path_for_network(wallet: &Path, network: NetworkProfile, ext: &str) -> PathBuf {
    match network {
        NetworkProfile::Mainnet => wallet.with_extension(ext),
        NetworkProfile::TestnetBeta => wallet.with_extension(format!("testnet.{ext}")),
        NetworkProfile::LocalDevnet => wallet.with_extension(format!("devnet.{ext}")),
    }
}

/// Name of the token file in the standalone gateway's `--data-dir`.
pub const TOKEN_FILE_NAME: &str = "operator-token";

/// Where the live gateway keeps the operator token for `wallet` on `network`: beside the wallet
/// file, like its other sidecar files.
pub fn token_path_for_wallet(wallet: &Path, network: NetworkProfile) -> PathBuf {
    sidecar_path_for_network(wallet, network, TOKEN_FILE_NAME)
}

/// Name of the agent token file (beside the wallet file, like [`TOKEN_FILE_NAME`]).
pub const AGENT_TOKEN_FILE_NAME: &str = "agent-token";

/// Where the live gateway keeps the **agent token** for `wallet` on `network`: the token an MCP
/// client sends (`Authorization: Bearer`) to reach `POST /mcp`, and nothing else on the wallet
/// listener.
pub fn agent_token_path_for_wallet(wallet: &Path, network: NetworkProfile) -> PathBuf {
    sidecar_path_for_network(wallet, network, AGENT_TOKEN_FILE_NAME)
}

/// Where the standalone gateway keeps the operator token: `--data-dir`/[`TOKEN_FILE_NAME`].
pub fn token_path_for_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(TOKEN_FILE_NAME)
}

/// The secret that admits the operator to the wallet listener: 256 random bits, as 64 hex digits.
#[derive(Clone)]
pub struct OperatorToken(String, Option<Arc<OneTimeLogin>>);

impl PartialEq for OperatorToken {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for OperatorToken {}

impl Drop for OperatorToken {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

/// How long the login code in a launcher page ([`OperatorToken::write_login_launcher`]) works.
pub const LOGIN_LAUNCHER_TTL: Duration = Duration::from_secs(60);

struct OneTimeLogin {
    code: String,
    made: Instant,
    page: PathBuf,
    used: AtomicBool,
}

impl OneTimeLogin {
    fn redeem(&self, presented: &str) -> bool {
        if self.made.elapsed() > LOGIN_LAUNCHER_TTL
            || !ct_eq_slice(presented.as_bytes(), self.code.as_bytes())
        {
            return false;
        }
        let first = !self.used.swap(true, Ordering::SeqCst);
        if first {
            self.forget_page();
        }
        first
    }

    fn forget_page(&self) {
        let _ = fs::remove_file(&self.page);
    }
}

impl Drop for OneTimeLogin {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.code).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

impl std::fmt::Debug for OperatorToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorToken(..)")
    }
}

impl OperatorToken {
    /// Makes a new token and writes it to `path`, replacing any earlier one (owner-only).
    pub fn issue(path: &Path) -> io::Result<Self> {
        let token = Self(Hash32(os_random_32()).to_hex(), None);
        write_owner_only_file(path, format!("{}\n", token.0).as_bytes())?;
        Ok(token)
    }

    /// Writes a launcher page to `path` (owner-only) holding a one-time login code.
    pub fn write_login_launcher(&mut self, wallet_addr: SocketAddr, path: &Path) -> io::Result<()> {
        let login = Arc::new(OneTimeLogin {
            code: Hash32(os_random_32()).to_hex(),
            made: Instant::now(),
            page: path.to_owned(),
            used: AtomicBool::new(false),
        });
        let url = format!("http://{wallet_addr}/login#{}", login.code);
        let page = format!(
            "<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>Credits wallet</title><script>location.replace({url:?});</script><p>Opening the wallet&hellip;</p>\n"
        );
        write_owner_only_file(path, page.as_bytes())?;
        let expiring = Arc::clone(&login);
        let _ = std::thread::Builder::new()
            .name("xcr-login-launcher".into())
            .spawn(move || {
                std::thread::sleep(LOGIN_LAUNCHER_TTL);
                expiring.used.store(true, Ordering::SeqCst);
                expiring.forget_page();
            });
        self.1 = Some(login);
        Ok(())
    }

    fn redeem_login_code(&self, presented: &str) -> bool {
        self.1.as_ref().is_some_and(|l| l.redeem(presented))
    }

    /// Reads the token a running gateway wrote to `path` (for scripts and tests).
    pub fn read(path: &Path) -> io::Result<Self> {
        let raw = read_owner_only_file(path)?;
        let text = String::from_utf8_lossy(&raw);
        let t = text.trim();
        if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(t.to_owned(), None))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "that file does not hold an operator token",
            ))
        }
    }

    /// The token itself, for an `Authorization: Bearer` header.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The address that logs a browser in to the wallet listener at `wallet_addr`.
    pub fn login_url(&self, wallet_addr: SocketAddr) -> String {
        format!("http://{wallet_addr}/login#{}", self.0)
    }
}

/// One HTTP/1.1 request to the wallet listener at `addr`, as its operator (`Authorization: Bearer`).
pub fn operator_request(
    addr: SocketAddr,
    token: &OperatorToken,
    method: &str,
    target: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<(u16, String)> {
    let auth = format!("Authorization: Bearer {}\r\n{headers}", token.as_str());
    crate::http_exchange(addr, method, target, &auth, body).map(|(code, _, body)| (code, body))
}

fn bearer(raw_http: &str) -> Option<&str> {
    crate::http_guard::header(raw_http, "authorization").and_then(|v| {
        let (scheme, rest) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
    })
}

const MAX_SESSIONS: usize = 16;

/// The wallet listener's door: the operator token and the browser sessions it has opened.
pub struct OperatorGate {
    token: OperatorToken,
    agent: Option<OperatorToken>,
    cookie_name: String,
    sessions: VecDeque<String>,
}

impl Drop for OperatorGate {
    fn drop(&mut self) {
        for s in self.sessions.drain(..) {
            let mut bytes = s.into_bytes();
            zeroize_bytes(&mut bytes);
        }
    }
}

/// What [`OperatorGate::check`] decided about a request on the wallet listener.
#[non_exhaustive]
pub enum Admission {
    Operator { bearer: bool },
    Open,
    Answer(&'static str, &'static str, String, String),
}

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Credits wallet: sign in</title>
<style>body{background:#0f1215;color:#eef2f6;font:15px system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}main{max-width:30em;padding:24px}code{color:#c8a96e}</style>
</head><body><main><h1>Credits wallet</h1><p id="msg">Signing in&hellip;</p></main>
<script>
(async () => {
  const msg = document.getElementById('msg');
  const token = location.hash.slice(1);
  history.replaceState(null, '', '/login');
  if (!/^[0-9a-f]{64}$/.test(token)) {
    msg.textContent = 'Open the login link the gateway printed when it started (or start it with --open). Programs send the token from the operator-token file as "Authorization: Bearer <token>".';
    return;
  }
  const r = await fetch('/api/login', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } }).catch(() => null);
  if (r && r.ok) { location.replace('/'); return; }
  msg.textContent = 'That login link is out of date: the gateway makes a new one each time it starts. Use the link it printed last.';
})();
</script></body></html>
"#;

const NEEDS_LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Credits wallet: sign in</title></head>
<body style="background:#0f1215;color:#eef2f6;font:15px system-ui,sans-serif;padding:24px">
<h1>Sign in to this wallet</h1>
<p>Open the login link the gateway printed when it started, or start it with <code>--open</code>.
The link holds the token from the gateway's <code>operator-token</code> file (beside the wallet
file, or in <code>--data-dir</code>), which only the user running the gateway can read.</p>
</body></html>
"#;

const NEEDS_LOGIN_JSON: &str = r#"{"accepted":false,"error":"The wallet answers only its operator: send Authorization: Bearer <token from the operator-token file>, or sign in with the login link the gateway printed."}"#;

impl OperatorGate {
    /// The door of the wallet listener on `port`, opened by `token`.
    pub fn new(token: OperatorToken, port: u16) -> Self {
        Self {
            token,
            agent: None,
            cookie_name: format!("xcr_wallet_{port}"),
            sessions: VecDeque::new(),
        }
    }

    /// Lets `agent` in to `POST /mcp`, and only there.
    pub fn set_agent_token(&mut self, agent: OperatorToken) {
        self.agent = Some(agent);
    }

    fn bearer_ok(&self, raw_http: &str) -> bool {
        bearer(raw_http).is_some_and(|t| ct_eq_slice(t.as_bytes(), self.token.as_str().as_bytes()))
    }

    fn agent_bearer_ok(&self, raw_http: &str) -> bool {
        match (&self.agent, bearer(raw_http)) {
            (Some(agent), Some(t)) => ct_eq_slice(t.as_bytes(), agent.as_str().as_bytes()),
            _ => false,
        }
    }

    fn login_code_ok(&self, raw_http: &str) -> bool {
        bearer(raw_http).is_some_and(|code| self.token.redeem_login_code(code))
    }

    fn session_ok(&self, raw_http: &str) -> bool {
        let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
        let presented = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim().eq_ignore_ascii_case("cookie").then_some(v)
            })
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                (k.trim() == self.cookie_name).then(|| v.trim())
            });
        let mut ok = false;
        for value in presented {
            for s in &self.sessions {
                ok |= ct_eq_slice(value.as_bytes(), s.as_bytes());
            }
        }
        ok
    }

    /// Decides a request that `crate::http_guard::admit` let in on the wallet listener.
    pub fn check(&mut self, method: &str, path: &str, raw_http: &str) -> Admission {
        match (method, path) {
            ("GET", "/login") => {
                return Admission::Answer(
                    "200 OK",
                    "text/html; charset=utf-8",
                    String::new(),
                    LOGIN_HTML.to_owned(),
                );
            }
            ("POST", "/api/login") => {
                if !self.bearer_ok(raw_http) && !self.login_code_ok(raw_http) {
                    return Admission::Answer(
                        "401 Unauthorized",
                        "application/json",
                        String::new(),
                        String::from(r#"{"ok":false,"error":"wrong or missing operator token"}"#),
                    );
                }
                let session = Hash32(os_random_32()).to_hex();
                if self.sessions.len() >= MAX_SESSIONS
                    && let Some(evicted) = self.sessions.pop_front()
                {
                    let mut bytes = evicted.into_bytes();
                    zeroize_bytes(&mut bytes);
                }
                self.sessions.push_back(session.clone());
                return Admission::Answer(
                    "200 OK",
                    "application/json",
                    format!(
                        "Set-Cookie: {}={session}; Path=/; HttpOnly; SameSite=Strict\r\n",
                        self.cookie_name
                    ),
                    String::from(r#"{"ok":true}"#),
                );
            }
            ("GET", "/micropass") | ("GET", "/healthz") => return Admission::Open,
            ("POST", "/mcp") if self.agent_bearer_ok(raw_http) => {
                return Admission::Operator { bearer: true };
            }
            _ => {}
        }
        if self.bearer_ok(raw_http) {
            return Admission::Operator { bearer: true };
        }
        if self.session_ok(raw_http) {
            return Admission::Operator { bearer: false };
        }
        if method == "GET" && path == "/" {
            Admission::Answer(
                "401 Unauthorized",
                "text/html; charset=utf-8",
                String::new(),
                NEEDS_LOGIN_HTML.to_owned(),
            )
        } else {
            Admission::Answer(
                "401 Unauthorized",
                "application/json",
                String::new(),
                NEEDS_LOGIN_JSON.to_owned(),
            )
        }
    }
}

/// Lets the operator through on the wallet listener.
pub fn admit_operator(
    gate: &mut Option<OperatorGate>,
    surface: crate::server::Surface,
    method: &str,
    path: &str,
    raw_http: &str,
    conn: &mut crate::server::Conn,
    base_headers: &str,
) -> Option<bool> {
    if surface == crate::server::Surface::Public {
        return Some(false);
    }
    let admission = match gate {
        Some(gate) => gate.check(method, path, raw_http),
        None => Admission::Answer(
            "401 Unauthorized",
            "application/json",
            String::new(),
            NEEDS_LOGIN_JSON.to_owned(),
        ),
    };
    match admission {
        Admission::Operator { bearer } => Some(bearer),
        Admission::Open => Some(false),
        Admission::Answer(status, content_type, headers, body) => {
            conn.respond(
                status,
                content_type,
                &format!("{base_headers}{headers}"),
                body.as_bytes(),
            );
            None
        }
    }
}

/// Issues or wraps the operator gate for `wallet_addr`.
pub fn gate_for(
    wallet_addr: Option<SocketAddr>,
    token: Option<OperatorToken>,
    token_path: &Path,
) -> io::Result<Option<OperatorGate>> {
    let Some(addr) = wallet_addr else {
        return Ok(None);
    };
    let token = match token {
        Some(t) => t,
        None => OperatorToken::issue(token_path)?,
    };
    Ok(Some(OperatorGate::new(token, addr.port())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xcr_gw_operator_{tag}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        xcr_sdk::owner_only::ensure_owner_only_dir(&d).unwrap();
        d
    }

    fn req(method: &str, path: &str, headers: &str) -> String {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n{headers}\r\n")
    }

    #[test]
    fn sidecar_paths_follow_network_profile() {
        let w = Path::new("dir/credit.wallet");
        assert_eq!(
            token_path_for_wallet(w, NetworkProfile::Mainnet),
            PathBuf::from("dir/credit.operator-token")
        );
        assert_eq!(
            token_path_for_wallet(w, NetworkProfile::TestnetBeta),
            PathBuf::from("dir/credit.testnet.operator-token")
        );
        assert_eq!(
            token_path_for_wallet(w, NetworkProfile::LocalDevnet),
            PathBuf::from("dir/credit.devnet.operator-token")
        );
    }

    #[test]
    fn the_token_file_is_new_at_every_start_and_only_its_owner_can_read_it() {
        let dir = temp("file");
        let path = token_path_for_data_dir(&dir);
        let a = OperatorToken::issue(&path).unwrap();
        assert_eq!(OperatorToken::read(&path).unwrap(), a);
        assert_eq!(a.as_str().len(), 64);
        assert!(xcr_sdk::owner_only::is_owner_only(&path));
        let b = OperatorToken::issue(&path).unwrap();
        assert_ne!(a, b);
        assert_eq!(OperatorToken::read(&path).unwrap(), b);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert!(!format!("{b:?}").contains(b.as_str()));
        let url = b.login_url("127.0.0.1:8081".parse().unwrap());
        assert_eq!(url, format!("http://127.0.0.1:8081/login#{}", b.as_str()));
        let launcher = dir.join("operator-token.html");
        let mut b = b;
        b.write_login_launcher("127.0.0.1:8081".parse().unwrap(), &launcher)
            .unwrap();
        let page = fs::read_to_string(&launcher).unwrap();
        assert!(page.contains("http://127.0.0.1:8081/login#"));
        assert!(!page.contains(b.as_str()));
        let _ = fs::remove_file(&launcher);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_agent_token_opens_mcp_and_nothing_else() {
        let dir = temp("agent");
        let token = OperatorToken::issue(&dir.join("t")).unwrap();
        let agent = OperatorToken::issue(&dir.join("a")).unwrap();
        let mut gate = OperatorGate::new(token, 8081);
        gate.set_agent_token(agent.clone());
        let auth = format!("Authorization: Bearer {}\r\n", agent.as_str());
        assert!(matches!(
            gate.check("POST", "/mcp", &req("POST", "/mcp", &auth)),
            Admission::Operator { bearer: true }
        ));
        for (method, path) in [
            ("GET", "/"),
            ("GET", "/api/state"),
            ("POST", "/api/pay"),
            ("GET", "/api/backup"),
            ("POST", "/rpc"),
            ("GET", "/api/agent"),
            ("POST", "/api/agent/policy"),
            ("POST", "/api/agent/approve"),
            ("POST", "/api/login"),
            ("GET", "/mcp"),
        ] {
            assert!(
                matches!(
                    gate.check(method, path, &req(method, path, &auth)),
                    Admission::Answer("401 Unauthorized", ..)
                ),
                "{method} {path}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_launcher_code_logs_in_once_and_the_page_is_deleted() {
        let dir = temp("launcher");
        let mut token = OperatorToken::issue(&dir.join("t")).unwrap();
        let page = dir.join("t.html");
        token
            .write_login_launcher("127.0.0.1:8081".parse().unwrap(), &page)
            .unwrap();
        let html = fs::read_to_string(&page).unwrap();
        let code = html
            .split("/login#")
            .nth(1)
            .and_then(|rest| rest.get(..64))
            .unwrap()
            .to_owned();
        let mut gate = OperatorGate::new(token.clone(), 8081);
        let bearer = format!("Authorization: Bearer {code}\r\n");
        assert!(matches!(
            gate.check("GET", "/api/state", &req("GET", "/api/state", &bearer)),
            Admission::Answer("401 Unauthorized", ..)
        ));
        let login = |gate: &mut OperatorGate| {
            gate.check("POST", "/api/login", &req("POST", "/api/login", &bearer))
        };
        assert!(matches!(login(&mut gate), Admission::Answer("200 OK", ..)));
        assert!(
            !page.exists(),
            "the launcher page is deleted when its code is used"
        );
        assert!(matches!(
            login(&mut gate),
            Admission::Answer("401 Unauthorized", ..)
        ));
        assert!(matches!(
            gate.check(
                "POST",
                "/api/login",
                &req(
                    "POST",
                    "/api/login",
                    &format!("Authorization: Bearer {}\r\n", token.as_str())
                )
            ),
            Admission::Answer("200 OK", ..)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_token_or_a_session_it_opened_admits_a_request() {
        let dir = temp("gate");
        let token = OperatorToken::issue(&dir.join("t")).unwrap();
        let mut gate = OperatorGate::new(token.clone(), 8081);
        let tok = token.as_str();
        let admitted = |gate: &mut OperatorGate, headers: &str| {
            matches!(
                gate.check("GET", "/api/state", &req("GET", "/api/state", headers)),
                Admission::Operator { .. }
            )
        };

        assert!(!admitted(&mut gate, ""));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Bearer {}\r\n", "0".repeat(64))
        ));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Basic {tok}\r\n")
        ));
        assert!(!admitted(
            &mut gate,
            &format!("Authorization: Bearer {}\r\n", &tok[..63])
        ));
        assert!(!admitted(&mut gate, "Cookie: xcr_wallet_8081=abc\r\n"));
        assert!(!admitted(
            &mut gate,
            &format!("Cookie: xcr_wallet_8081={tok}\r\n")
        ));

        assert!(matches!(
            gate.check(
                "GET",
                "/",
                &req("GET", "/", &format!("Authorization: Bearer {tok}\r\n"))
            ),
            Admission::Operator { bearer: true }
        ));

        let bad = gate.check(
            "POST",
            "/api/login",
            &req("POST", "/api/login", "Authorization: Bearer nope\r\n"),
        );
        assert!(matches!(bad, Admission::Answer("401 Unauthorized", ..)));
        let Admission::Answer(status, _, headers, _) = gate.check(
            "POST",
            "/api/login",
            &req(
                "POST",
                "/api/login",
                &format!("Authorization: Bearer {tok}\r\n"),
            ),
        ) else {
            panic!("login must answer");
        };
        assert_eq!(status, "200 OK");
        assert!(headers.contains("HttpOnly"), "{headers}");
        assert!(headers.contains("SameSite=Strict"), "{headers}");
        let cookie = headers
            .strip_prefix("Set-Cookie: ")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert!(!cookie.contains(tok), "the cookie is not the token");
        assert!(matches!(
            gate.check(
                "GET",
                "/api/state",
                &req("GET", "/api/state", &format!("Cookie: a=b; {cookie}\r\n"))
            ),
            Admission::Operator { bearer: false }
        ));
        let other = cookie.replace("8081", "9999");
        assert!(!admitted(&mut gate, &format!("Cookie: {other}\r\n")));

        let Admission::Answer(status, _, _, body) = gate.check("GET", "/", &req("GET", "/", ""))
        else {
            panic!()
        };
        assert_eq!(status, "401 Unauthorized");
        assert!(!body.contains("CSRF"));
        assert!(matches!(
            gate.check("GET", "/login", &req("GET", "/login", "")),
            Admission::Answer("200 OK", ..)
        ));
        assert!(matches!(
            gate.check("GET", "/micropass", &req("GET", "/micropass", "")),
            Admission::Open
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
