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

//! Live Network-Connected Consumer Wallet & Merchant POS Gateway (`xcr-gateway --testnet --wallet <PATH>`).
//!
//! Includes CSRF session-token protection (`X-XCR-Token`), memory-hard sealed wallet lock/unlock,
//! natural decimal `XCR` parsing, AEAD-encrypted local activity history (`<wallet>.history`),
//! zero-click stealth auto-sweeping, visual `@contacts`, QR checkout, and Bearer Cash Vouchers.
//!
//! This file keeps the gateway's state and its HTTP router; what each route does lives in the
//! child modules. The router's `match (method, path)` must stay here: `xcr-websites`'s
//! `scripts/dev-site.rs` reads this file as text to build the endpoint reference.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::StealthMetaAddress;
#[cfg(test)]
use xcr_primitives::Hash32;
use xcr_primitives::{Address, Amount, VaultState};
use xcr_sdk::{
    PaymentRequestUri, QrCode, UnlockedSeed, format_pay_button_json, format_well_known_pay_json,
};

use self::request::{
    body_string_param, body_u8_param, parse_amount_or_chips, parse_explicit_amount_or_chips,
    request_host, zeroize_string,
};
use crate::http_guard::Endpoint;
use crate::jsonrpc::handle_jsonrpc_post;
use crate::server::{GatewayListeners, Incoming, Intake};
use crate::webhook::EMBED_CHECKOUT_JS;
use crate::{check_csrf_request_allowed, http_guard, json_escape, percent_decode, query_param};
use xcr_http_kit::UnlockRateLimiter;
use xcr_merchant_pos::{CheckoutIndex, Invoices, ReceiptDesk};

mod checkout;
mod cheques;
mod instruments;
mod micropass;
mod pay;
mod recovery;
mod request;
mod session;
mod signing;
mod state;
mod stealth;
mod streams;
mod subscriptions;
mod vouchers;

const LIVE_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const WALLET_LOCKED_JSON: &str = r#"{"accepted":false,"ok":false,"error":"wallet is locked"}"#;
/// Maximum HTTP request size (`256 KiB`) accepted by the live web-wallet gateway so `SLH-DSA-256s`
/// and multisig payloads (`~60–192 KiB`) succeed without truncation or `413` rejection.
pub const MAX_LIVE_WALLET_REQUEST_BYTES: usize = 256 * 1024;

struct LiveWalletGateway {
    wallet_path: PathBuf,
    /// The unlocked wallet; its keys are the ones for `network` ([`UnlockedSeed`]).
    unlocked_seed: Option<UnlockedSeed>,
    encrypted_on_disk: bool,
    account_addr: Option<Address>,
    stealth_meta: Option<StealthMetaAddress>,
    node_addr: SocketAddr,
    /// Short code of `stealth_meta` once published to the node (`xcrsid1_`).
    published_short_code: Option<String>,
    last_publish_attempt: Option<Instant>,
    network_label: String,
    /// The network this gateway serves, which picks the wallet's keys.
    network: NetworkProfile,
    vault: VaultState,
    csrf_token: String,
    rendered_wallet_html: String,
    scanned_non_mine: HashSet<Address>,
    last_stealth_sweep: Option<Instant>,
    /// The last sweep found no node to ask (`stealth::STEALTH_SWEEP_RETRY`).
    last_sweep_failed: bool,
    /// The shop's webhook deliveries (`--webhook`), if it has a webhook URL.
    webhook: Option<crate::webhook::outbox::WebhookOutbox>,
    webhook_secret: String,
    unlock_limiter: UnlockRateLimiter,
    /// The shop's open invoices and their prices (`Invoices`).
    invoices: Invoices,
    /// What the public checkout answers from, without reading a file (`CheckoutIndex`).
    index: CheckoutIndex,
    /// A checkout poll asked for new payments to be looked for, after its answer is sent.
    sweep_wanted: bool,
    http402_prices: Vec<(String, Amount)>,
    http402_gate: Option<crate::agent_pay::Http402Gate>,
    agent_account: crate::agent_pay::ScopedAgentAccount,
    /// The streams this gateway sells (`--stream`), and their sessions once the wallet is open.
    stream_resources: Vec<crate::agent_stream::StreamResource>,
    stream_hub: Option<std::sync::Arc<crate::agent_stream::StreamHub>>,
    /// The web micropass (`crate::micropass`): its window's token and requests awaiting an answer.
    micropass: micropass::MicropassSession,
}

impl Drop for LiveWalletGateway {
    fn drop(&mut self) {
        let secret = std::mem::take(&mut self.webhook_secret);
        zeroize_string(secret);
        let csrf = std::mem::take(&mut self.csrf_token);
        zeroize_string(csrf);
        let html = std::mem::take(&mut self.rendered_wallet_html);
        zeroize_string(html);
    }
}

fn gateway_response_headers(surface: crate::server::Surface, kind: Endpoint) -> &'static str {
    match kind {
        Endpoint::Wallet => crate::ui::WALLET_STRICT_HEADERS,
        _ => http_guard::response_headers(surface, kind),
    }
}

/// What a live gateway can be started with beyond its wallet, node and network.
#[derive(Clone, Default)]
pub struct LiveGatewayOptions {
    /// The wallet file's passphrase, if it is encrypted.
    pub initial_password: Option<String>,
    pub webhook_url: Option<String>,
    /// Signs webhooks and checks the shop's checkout intents (`crate::webhook`). Empty, or one
    /// that passes [`crate::webhook::check_webhook_secret`]; required with `webhook_url`.
    /// Without it the public checkout takes no invoices.
    pub webhook_secret: String,
    /// Metered streams to sell (`crate::agent_stream`), each under its own name.
    pub stream_resources: Vec<crate::agent_stream::StreamResource>,
    /// Server-enforced minimum `HTTP 402` prices by resource path (`(resource, min_amount)`).
    pub http402_prices: Vec<(String, Amount)>,
    /// The token that admits the operator to the wallet listener (`crate::operator`). `None`
    /// issues a new one, written to [`crate::operator::token_path_for_wallet`].
    pub operator_token: Option<crate::operator::OperatorToken>,
}

impl std::fmt::Debug for LiveGatewayOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveGatewayOptions")
            .field(
                "initial_password",
                &self.initial_password.as_ref().map(|_| "<redacted>"),
            )
            .field("webhook_url", &self.webhook_url)
            .field(
                "webhook_secret",
                &if self.webhook_secret.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("stream_resources", &self.stream_resources)
            .field("http402_prices", &self.http402_prices)
            .field("operator_token", &self.operator_token)
            .finish()
    }
}

/// Serves the Browser Wallet & Merchant POS Terminal connected to a live UDP `xcr-node` on
/// `network`, whose keys the wallet uses ([`xcr_sdk::network_seed`]).
///
/// `listeners` says who is served ([`GatewayListeners`]): customers on a public socket, the
/// owner on a loopback wallet socket, or both. Wallet routes exist only on the wallet socket.
pub fn serve_live_wallet_gateway(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_password(
        listeners,
        wallet_path,
        None,
        node_addr,
        network_label,
        network,
    )
}

/// Serves the Browser Wallet & Merchant POS Terminal with an optional initial wallet passphrase.
pub fn serve_live_wallet_gateway_with_password(
    listeners: GatewayListeners,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
) -> io::Result<()> {
    serve_live_wallet_gateway_full(
        listeners,
        wallet_path,
        initial_password,
        node_addr,
        network_label,
        network,
        None,
        String::new(),
    )
}

/// Serves the full Browser Wallet, Embeddable Checkout JS, and HMAC-Signed Webhook Merchant Gateway.
///
/// With a `webhook_url`, `webhook_secret` must pass [`crate::webhook::check_webhook_secret`]
/// (not the retired public default, at least 16 characters), or this returns `InvalidInput`
/// without serving anything.
#[allow(clippy::too_many_arguments)]
pub fn serve_live_wallet_gateway_full(
    listeners: GatewayListeners,
    wallet_path: &Path,
    initial_password: Option<&str>,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    webhook_url: Option<String>,
    webhook_secret: String,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_options(
        listeners,
        wallet_path,
        node_addr,
        network_label,
        network,
        LiveGatewayOptions {
            initial_password: initial_password.map(str::to_owned),
            webhook_url,
            webhook_secret,
            stream_resources: Vec::new(),
            http402_prices: Vec::new(),
            operator_token: None,
        },
    )
}

/// Serves the live gateway with every option ([`LiveGatewayOptions`]): the wallet, the merchant
/// checkout and webhooks, and any metered streams it sells.
///
/// Returns `InvalidInput`, without serving anything, for a webhook secret that fails
/// [`crate::webhook::check_webhook_secret`], a stream resource that fails
/// [`crate::agent_stream::StreamResource::validate`] or repeats a name, or a wallet listener
/// that is not bound to loopback ([`GatewayListeners`]).
pub fn serve_live_wallet_gateway_with_options(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: LiveGatewayOptions,
) -> io::Result<()> {
    let LiveGatewayOptions {
        mut initial_password,
        webhook_url,
        webhook_secret,
        stream_resources,
        http402_prices,
        operator_token,
    } = options;
    // The secret signs webhooks and checks the shop's checkout intents (`crate::webhook`).
    if webhook_url.is_some() || !webhook_secret.is_empty() {
        crate::webhook::check_webhook_secret(&webhook_secret)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    if let Some(url) = &webhook_url {
        crate::webhook::check_webhook_url(url)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    for (i, res) in stream_resources.iter().enumerate() {
        res.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if stream_resources[..i].iter().any(|r| r.name == res.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("two streams are both called `{}`", res.name),
            ));
        }
    }
    let mut gw = LiveWalletGateway::open(
        wallet_path,
        initial_password.as_deref(),
        node_addr,
        network_label,
        network,
    )?;
    if let Some(pw) = initial_password.take() {
        zeroize_string(pw);
    }
    gw.webhook = match webhook_url {
        Some(url) => Some(crate::webhook::outbox::WebhookOutbox::start(
            &url,
            &webhook_secret,
            Some(xcr_wallet::sidecar_path_for_network(
                wallet_path,
                network,
                "webhooks",
            )),
        )?),
        None => None,
    };
    gw.webhook_secret = webhook_secret;
    gw.stream_resources = stream_resources;
    gw.http402_prices = http402_prices;
    if let Some(gate) = gw.http402_gate.as_mut() {
        for (res, amt) in &gw.http402_prices {
            gate.set_resource_price(res.clone(), *amt);
        }
    }
    let rendered_wallet_html = gw.rendered_wallet_html.clone();
    let relay_desk = std::sync::Arc::new(std::sync::Mutex::new(crate::relay::RelayDesk::new(
        node_addr,
        Some(xcr_wallet::sidecar_path_for_network(
            wallet_path,
            network,
            "relay-queue",
        )),
        network,
    )));
    crate::relay::spawn_retry_thread(std::sync::Arc::clone(&relay_desk));

    gw.record_stream_income();
    let wallet_addr = listeners.wallet_addr();
    let intake = Intake::start_gateway(listeners, MAX_LIVE_WALLET_REQUEST_BYTES)?;
    let mut gate = crate::operator::gate_for(
        wallet_addr,
        operator_token,
        &crate::operator::token_path_for_wallet(wallet_path, network),
    )?;
    // MCP clients get a token of their own that opens `/mcp` and nothing else.
    if let Some(gate) = gate.as_mut() {
        gate.set_agent_token(crate::operator::OperatorToken::issue(
            &crate::operator::agent_token_path_for_wallet(wallet_path, network),
        )?);
    }
    // Customers' receipts, queued and opened off this thread (`receipt_desk`).
    let mut receipt_desk =
        ReceiptDesk::start(crate::merchant::receipts_path(wallet_path), node_addr);
    gw.sync_receipts(&mut receipt_desk);
    loop {
        let Incoming {
            request: req_text,
            body: raw_body_bytes,
            peer: peer_addr,
            surface,
            mut conn,
        } = intake.next();
        gw.record_stream_income();
        gw.sync_receipts(&mut receipt_desk);
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let full_target = parts.next().unwrap_or("/");
        let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

        // Unauthenticated lightweight health probe on both surfaces. On the loopback wallet
        // listener, cross-site / DNS-rebound / proxy requests are still refused so other websites
        // cannot fingerprint a local wallet.
        if method == "GET" && path == "/healthz" {
            if surface == crate::server::Surface::Wallet
                && let Some(why) = http_guard::refuse_wallet_request_from(
                    &req_text,
                    Some(peer_addr.ip().to_canonical()),
                )
            {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                conn.respond(
                    "403 Forbidden",
                    "application/json",
                    crate::ui::WALLET_STRICT_HEADERS,
                    body.as_bytes(),
                );
                continue;
            }
            let hdrs = if surface == crate::server::Surface::Wallet {
                crate::ui::WALLET_STRICT_HEADERS
            } else {
                http_guard::response_headers(surface, Endpoint::Shop { cors: false })
            };
            conn.respond("200 OK", "application/json", hdrs, br#"{"ok":true}"#);
            continue;
        }

        // Which routes exist depends on the listener the request came in by: the public one
        // has only the shop's (`http_guard::admit`).
        let kind = match http_guard::admit(surface, method, path, &req_text, peer_addr.ip()) {
            Ok(kind) => kind,
            Err((status, why)) => {
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                conn.respond(
                    status,
                    "application/json",
                    crate::ui::WALLET_STRICT_HEADERS,
                    body.as_bytes(),
                );
                continue;
            }
        };
        // On the wallet listener, only the operator (`crate::operator`).
        let base_hdrs = gateway_response_headers(surface, kind);
        let Some(operator_bearer) = crate::operator::admit_operator(
            &mut gate, surface, method, path, &req_text, &mut conn, base_hdrs,
        ) else {
            continue;
        };
        let mut extra_hdrs = Cow::Borrowed(base_hdrs);
        // Relaying signed payments spends nothing of this gateway's, so anyone may post: the
        // relay routes are public endpoints (`http_guard::endpoint`), passed by the check above.
        if path.starts_with("/api/relay") {
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            if let Some((status, json)) =
                crate::relay::handle(&relay_desk, method, path, query, body)
            {
                conn.respond(status, "application/json", &extra_hdrs, json.as_bytes());
                continue;
            }
        }
        // `/rpc` is for programs as well as the wallet page (stateless read + raw signed tx), and
        // `Endpoint::Shop` `POST` routes (`/api/cover-fee`, `/api/receipt`) are customer-facing.
        // Every mutating `Endpoint::Wallet` `POST` route MUST carry the server's `X-XCR-CSRF` /
        // `X-XCR-Token` header regardless of whether `Origin` / `Sec-Fetch-Site` are omitted,
        // unless it carries the operator token itself (`Authorization: Bearer`): a browser never
        // sends that on its own, so it cannot be forged by another page the way a cookie can.
        //
        // The micropass window (`crate::micropass`) has a token of its own, good for its two
        // requests and nothing else: it is the one wallet page other sites can open.
        let from_micropass_window =
            matches!(path, "/api/micropass/request" | "/api/micropass/confirm")
                && check_csrf_request_allowed(&req_text, &gw.micropass.token);
        if method == "POST"
            && kind == Endpoint::Wallet
            && !operator_bearer
            && !from_micropass_window
            && !check_csrf_request_allowed(&req_text, &gw.csrf_token)
        {
            let body = r#"{"accepted":false,"error":"blocked by CSRF / session token protection"}"#;
            conn.respond(
                "403 Forbidden",
                "application/json",
                &extra_hdrs,
                body.as_bytes(),
            );
            continue;
        }

        let mut should_shutdown = false;
        let (status, content_type, body): (&str, &str, Cow<'_, str>) = match (method, path) {
            ("POST", "/rpc") => {
                let http_body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post(http_body, gw.node_addr)),
                )
            }
            ("GET", "/") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(&rendered_wallet_html),
            ),
            ("GET", "/wallet.css") => (
                "200 OK",
                "text/css; charset=utf-8",
                Cow::Borrowed(crate::ui::WALLET_CSS),
            ),
            ("GET", "/wallet.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(crate::ui::WALLET_JS),
            ),
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_CHECKOUT_JS),
            ),
            ("GET", "/embed/xcr-micropass.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(crate::micropass::EMBED_MICROPASS_JS),
            ),
            // Web micropass (crate::micropass): the window a site's button opens in the
            // visitor's own wallet, the request it passes on, and the visitor's budgets.
            ("GET", "/micropass") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Owned(gw.micropass.page.clone()),
            ),
            ("POST", "/api/micropass/request") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_request(raw_body)),
                )
            }
            ("POST", "/api/micropass/confirm") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_confirm(raw_body)),
                )
            }
            ("GET", "/api/micropass/sites") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.micropass_sites_json()),
            ),
            ("POST", "/api/micropass/site") => {
                let param = |k: &str| {
                    query_param(query, k)
                        .map(percent_decode)
                        .unwrap_or_default()
                };
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_micropass_site(
                        &param("origin"),
                        &param("monthly"),
                        &param("ceiling"),
                    )),
                )
            }
            ("GET", "/api/checkout-status") => {
                if gw.account_addr.is_none() || gw.stealth_meta.is_none() {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Borrowed(WALLET_LOCKED_JSON),
                    )
                } else {
                    let inv = query_param(query, "inv")
                        .map(percent_decode)
                        .unwrap_or_default();
                    // The price is the shop's (`invoices`); a `min_xcr` from the page is ignored.
                    // Answered from memory (`checkout_index`), the same locked or unlocked.
                    let status = gw.checkout_status_json(&inv, query);
                    ("200 OK", "application/json", Cow::Owned(status))
                }
            }
            // Receipts, refunds and proof of reserves (crate::merchant). A posted receipt is
            // queued (`receipt_desk`), with one answer whether the wallet is locked or not.
            ("POST", "/api/receipt") => {
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.trim())
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(receipt_desk.submit(body)),
                )
            }
            ("GET", "/api/receipts") => {
                if operator_bearer || check_csrf_request_allowed(&req_text, &gw.csrf_token) {
                    (
                        "200 OK",
                        "application/json",
                        Cow::Owned(crate::merchant::receipts_json(
                            gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                            &gw.wallet_path,
                        )),
                    )
                } else {
                    (
                        "403 Forbidden",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"error":"receipts are only shown on the shop's own terminal"}"#,
                        ),
                    )
                }
            }
            ("POST", "/api/refund") => {
                let id = query_param(query, "id")
                    .map(percent_decode)
                    .unwrap_or_default();
                let amt = query_param(query, "amount")
                    .map(percent_decode)
                    .unwrap_or_default();
                let answer = {
                    let _book = receipt_desk.book_lock();
                    crate::merchant::handle_refund(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &id,
                        &amt,
                    )
                };
                gw.reload_receipt_index();
                ("200 OK", "application/json", Cow::Owned(answer))
            }
            ("GET", "/api/receipt-key") => match gw.receive_code() {
                Some(key) => (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(r#"{{"key":"{}"}}"#, json_escape(&key))),
                ),
                None => (
                    "503 Service Unavailable",
                    "application/json",
                    Cow::Borrowed(WALLET_LOCKED_JSON),
                ),
            },
            ("GET", "/api/reserves") => match crate::merchant::reserves_report(&gw.wallet_path) {
                Some(text) => ("200 OK", "text/plain; charset=utf-8", Cow::Owned(text)),
                None => (
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    Cow::Borrowed("This shop hasn't published a reserves report."),
                ),
            },
            ("POST", "/api/reserves/publish") => {
                let label = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_default();
                let pad = query_param(query, "pad")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let body = req_text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or("");
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::merchant::handle_reserves_publish(
                        gw.unlocked_seed.as_ref().map(|s| s.as_bytes()),
                        &gw.wallet_path,
                        gw.node_addr,
                        &label,
                        pad,
                        body,
                    )),
                )
            }
            ("GET", "/api/subs") => ("200 OK", "application/json", Cow::Owned(gw.subs_json())),
            ("POST", "/api/subs/add") => {
                let lbl = query_param(query, "label")
                    .map(percent_decode)
                    .unwrap_or_else(|| "Sub".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let iv = query_param(query, "interval")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2_592_000);
                match parse_amount_or_chips(query, 100) {
                    Some(amt) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_sub_add(&lbl, &to, amt, iv)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/subs/cancel") => {
                let id = query_param(query, "id")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_sub_cancel(id)),
                )
            }
            ("POST", "/api/subs/run") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_sub_run()),
            ),
            ("POST", "/api/shamir/split") => {
                if query_param(query, "password").is_some() {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"passphrase must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let k = query_param(query, "k")
                        .and_then(|v| v.parse::<u8>().ok())
                        .or_else(|| body_u8_param(raw_body, "k"))
                        .unwrap_or(2);
                    let n = query_param(query, "n")
                        .and_then(|v| v.parse::<u8>().ok())
                        .or_else(|| body_u8_param(raw_body, "n"))
                        .unwrap_or(3);
                    let password = body_string_param(raw_body, "password").unwrap_or_default();
                    let from_wallet_page = http_guard::has_session_token(&req_text, &gw.csrf_token);
                    let (st, json) = gw.handle_shamir_split(from_wallet_page, k, n, &password);
                    zeroize_string(password);
                    (st, "application/json", Cow::Owned(json))
                }
            }
            ("POST", "/api/shamir/combine") => {
                if query_param(query, "shares").is_some()
                    || query_param(query, "password").is_some()
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"Shamir shares and passphrase must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let s = body_string_param(raw_body, "shares").unwrap_or_default();
                    let pw = body_string_param(raw_body, "password");
                    let (st, json) = gw.handle_shamir_combine(&s, pw.as_deref());
                    zeroize_string(s);
                    if let Some(p) = pw {
                        zeroize_string(p);
                    }
                    (st, "application/json", Cow::Owned(json))
                }
            }
            ("POST", "/api/cold/review") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let u = body_string_param(raw_body, "unsigned")
                    .or_else(|| query_param(query, "unsigned").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cold_review(&u)),
                )
            }
            ("POST", "/api/cold/sign") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let u = body_string_param(raw_body, "unsigned")
                    .or_else(|| query_param(query, "unsigned").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cold_sign(&u)),
                )
            }
            ("POST", "/api/pay-multi") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let b = query_param(query, "batch")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_pay_multi(&b, raw_body)),
                )
            }
            ("POST", "/api/multisig/review") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let p = body_string_param(raw_body, "policy")
                    .or_else(|| query_param(query, "policy").map(percent_decode))
                    .unwrap_or_default();
                let u = body_string_param(raw_body, "unsigned")
                    .or_else(|| query_param(query, "unsigned").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_multisig_review(&p, &u)),
                )
            }
            ("POST", "/api/multisig/sign") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let p = body_string_param(raw_body, "policy")
                    .or_else(|| query_param(query, "policy").map(percent_decode))
                    .unwrap_or_default();
                let u = body_string_param(raw_body, "unsigned")
                    .or_else(|| query_param(query, "unsigned").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_multisig_sign(&p, &u)),
                )
            }
            ("POST", "/api/htlc/lock") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                let asset = query_param(query, "asset")
                    .map(percent_decode)
                    .unwrap_or_else(|| "BTC-LN".to_owned());
                let ca = query_param(query, "counter")
                    .map(percent_decode)
                    .unwrap_or_else(|| "0.001".to_owned());
                match parse_amount_or_chips(query, 100) {
                    Some(amt) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_htlc_lock_and_offer(&to, amt, &asset, &ca)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/swap/accept") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let offer_id = body_string_param(raw_body, "offer_id")
                    .or_else(|| query_param(query, "offer_id").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_accept_swap_offer(&offer_id)),
                )
            }
            ("POST", "/api/swap/cancel") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let offer_id = body_string_param(raw_body, "offer_id")
                    .or_else(|| query_param(query, "offer_id").map(percent_decode))
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cancel_swap_offer(&offer_id)),
                )
            }
            ("POST", "/api/paychan/open") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_amount_or_chips(query, 500) {
                    Some(dep) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_paychan_open(&to, dep)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/paychan/tick") => {
                let cid = query_param(query, "cid")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_amount_or_chips(query, 50) {
                    Some(cum) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_paychan_tick(&cid, cum)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/paychan/close") => {
                let v = query_param(query, "voucher")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_paychan_close(&v)),
                )
            }
            ("POST", "/api/check/issue") => {
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_amount_or_chips(query, 1000) {
                    Some(amt) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_cheque_issue(&to, amt)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/check/cash") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_amount_or_chips(query, 500) {
                    Some(amt) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_cheque_cash_or_cancel(&u, amt, false)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/check/cancel") => {
                let u = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_cheque_cash_or_cancel(&u, Amount::ZERO, true)),
                )
            }
            ("POST", "/api/limited-key/issue") => match parse_amount_or_chips(query, 500) {
                Some(amt) => (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_session_issue(amt)),
                ),
                None => (
                    "400 Bad Request",
                    "application/json",
                    Cow::Borrowed(r#"{"ok":false,"error":"invalid or overflowing XCR amount"}"#),
                ),
            },
            ("POST", "/api/cover-fee") => {
                if let Some(raw_host) = http_guard::header(&req_text, "host")
                    && crate::merchant::validated_callback_authority(raw_host).is_none()
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"accepted":false,"error":"invalid Host header for /api/cover-fee"}"#,
                        ),
                    )
                } else {
                    let body = req_text
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b.trim())
                        .unwrap_or("");
                    (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_cover_fee(body)),
                    )
                }
            }
            ("POST", "/api/token/issue") => {
                let t = query_param(query, "ticker")
                    .map(percent_decode)
                    .unwrap_or_else(|| "VIP".to_owned());
                let s = query_param(query, "supply")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(1_000);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_asset_mint(&t, s)),
                )
            }
            ("GET", "/.well-known/xcr-pay.json") => match &gw.stealth_meta {
                Some(stealth_meta) => {
                    let user = query_param(query, "user")
                        .map(percent_decode)
                        .unwrap_or_else(|| "merchant".to_owned());
                    (
                        "200 OK",
                        "application/json",
                        Cow::Owned(format_well_known_pay_json(
                            &user,
                            stealth_meta,
                            &gw.network_label,
                        )),
                    )
                }
                None => (
                    "503 Service Unavailable",
                    "application/json",
                    Cow::Borrowed(WALLET_LOCKED_JSON),
                ),
            },
            ("GET", "/api/qr.svg") => {
                let data = match query_param(query, "data").map(percent_decode) {
                    Some(d) => Some(d),
                    None => gw.receive_code(),
                };
                match data {
                    None => (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Borrowed(WALLET_LOCKED_JSON),
                    ),
                    Some(d) if d.trim().starts_with("xcr://claim#") => {
                        zeroize_string(d);
                        (
                            "400 Bad Request",
                            "application/json",
                            Cow::Borrowed(
                                r#"{"error":"bearer voucher URIs must use POST /api/qr.svg with a JSON body, never URL query strings"}"#,
                            ),
                        )
                    }
                    Some(data) => match QrCode::encode_str(&data) {
                        Ok(qr) => (
                            "200 OK",
                            "image/svg+xml; charset=utf-8",
                            Cow::Owned(qr.to_svg(4)),
                        ),
                        Err(e) => (
                            "400 Bad Request",
                            "application/json",
                            Cow::Owned(format!(r#"{{"error":"{}"}}"#, json_escape(&e.to_string()))),
                        ),
                    },
                }
            }
            ("POST", "/api/qr.svg") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let data = body_string_param(raw_body, "data").or_else(|| gw.receive_code());
                match data {
                    None => (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Borrowed(WALLET_LOCKED_JSON),
                    ),
                    Some(data) => {
                        let out = match QrCode::encode_str(&data) {
                            Ok(qr) => (
                                "200 OK",
                                "image/svg+xml; charset=utf-8",
                                Cow::Owned(qr.to_svg(4)),
                            ),
                            Err(e) => (
                                "400 Bad Request",
                                "application/json",
                                Cow::Owned(format!(
                                    r#"{{"error":"{}"}}"#,
                                    json_escape(&e.to_string())
                                )),
                            ),
                        };
                        zeroize_string(data);
                        out
                    }
                }
            }
            ("GET", "/api/invoice-uri") => {
                let (Some(account_addr), Some(stealth_meta)) =
                    (gw.account_addr, gw.stealth_meta.clone())
                else {
                    conn.respond(
                        "503 Service Unavailable",
                        "application/json",
                        &extra_hdrs,
                        WALLET_LOCKED_JSON.as_bytes(),
                    );
                    continue;
                };
                match gw.open_invoice(surface, query) {
                    Err((st, json)) => (st, "application/json", Cow::Owned(json)),
                    Ok((inv, amount)) => {
                        let memo = query_param(query, "memo")
                            .map(percent_decode)
                            .unwrap_or_default();
                        // `cover=1`: the shop pays the customer's network fee. Covered payments go to
                        // the shop's public address (in full, never a short prefix), and the link says
                        // where the wallet sends the signed payment.
                        let cover = query_param(query, "cover").is_some_and(|v| v == "1");
                        // `account=1`: an exchange's deposit link, paid to its public account.
                        let account = query_param(query, "pocket").is_some_and(|v| v == "1");
                        let target = if cover || account {
                            xcr_crypto::format_payable_address(&account_addr)
                        } else {
                            stealth_meta.to_uri()
                        };
                        let req = PaymentRequestUri::new(target)
                            .with_amount(amount)
                            .with_invoice(inv.clone())
                            .with_memo(memo);
                        let req_host = request_host(&req_text);
                        let uri = match req_host
                            .as_deref()
                            .and_then(crate::merchant::validated_callback_authority)
                        {
                            Some((authority, scheme)) if cover => {
                                xcr_sdk::merchant_checkout::with_fee_cover(
                                    &req.to_uri(),
                                    &format!("{scheme}://{authority}/api/cover-fee"),
                                )
                            }
                            _ => req.to_uri(),
                        };
                        // Receipts (crate::merchant): `receipt=1` asks wallets to post a receipt here,
                        // `tr=1` asks for travel-rule details, `vasp=` names the exchange. A public
                        // account has no private address of its own, so the link carries the key.
                        let rkey = if cover || account {
                            gw.receive_code()
                        } else {
                            None
                        };
                        let uri = crate::merchant::add_receipt_params(
                            uri,
                            query_param(query, "receipt").is_some_and(|v| v == "1"),
                            query_param(query, "tr").is_some_and(|v| v == "1"),
                            &query_param(query, "vasp")
                                .map(percent_decode)
                                .unwrap_or_default(),
                            req_host.as_deref(),
                            rkey.as_deref(),
                        );
                        (
                            "200 OK",
                            "application/json",
                            Cow::Owned(format!(
                                r#"{{"uri":"{}","invoice":"{}"}}"#,
                                json_escape(&uri),
                                json_escape(&inv)
                            )),
                        )
                    }
                }
            }
            ("GET", "/api/state") => ("200 OK", "application/json", Cow::Owned(gw.state_json())),
            ("GET", "/api/pay-button") => match gw.account_addr {
                None => (
                    "503 Service Unavailable",
                    "application/json",
                    Cow::Borrowed(WALLET_LOCKED_JSON),
                ),
                Some(account_addr) => {
                    if surface != crate::server::Surface::Wallet
                        && query_param(query, "to").is_some()
                    {
                        (
                            "403 Forbidden",
                            "application/json; charset=utf-8",
                            Cow::Borrowed(
                                r#"{"accepted":false,"error":"destination override (?to=) is not permitted on public pay-button"}"#,
                            ),
                        )
                    } else {
                        let to = match surface {
                            crate::server::Surface::Wallet => query_param(query, "to")
                                .map(percent_decode)
                                .unwrap_or_else(|| {
                                    xcr_crypto::format_payable_address(&account_addr)
                                }),
                            _ => xcr_crypto::format_payable_address(&account_addr),
                        };
                        let amount = query_param(query, "amount")
                            .map(percent_decode)
                            .unwrap_or_else(|| "5.00".to_owned());
                        let label = query_param(query, "label")
                            .map(percent_decode)
                            .unwrap_or_else(|| "Payment".to_owned());
                        (
                            "200 OK",
                            "application/json; charset=utf-8",
                            Cow::Owned(format_pay_button_json(&to, &amount, &label)),
                        )
                    }
                }
            },
            ("GET", "/api/history") => {
                ("200 OK", "application/json", Cow::Owned(gw.history_json()))
            }
            ("GET", "/api/contacts") => {
                ("200 OK", "application/json", Cow::Owned(gw.contacts_json()))
            }
            ("POST", "/api/contacts/add") => {
                let alias = query_param(query, "alias")
                    .map(percent_decode)
                    .unwrap_or_default();
                let uri = query_param(query, "uri")
                    .map(percent_decode)
                    .unwrap_or_default();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(gw.handle_add_contact(&alias, &uri)),
                )
            }
            ("POST", "/api/wallet/lock") => {
                gw.lock(&mut receipt_desk);
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"locked":true}"#),
                )
            }
            ("POST", "/api/wallet/unlock") => {
                if query_param(query, "password").is_some()
                    || query_param(query, "current_password").is_some()
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"passphrase must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let pw = body_string_param(raw_body, "password").unwrap_or_default();
                    let cur_pw = body_string_param(raw_body, "current_password");
                    let (st, json) =
                        gw.handle_unlock_or_encrypt(peer_addr.ip(), &pw, cur_pw.as_deref());
                    zeroize_string(pw);
                    if let Some(cp) = cur_pw {
                        zeroize_string(cp);
                    }
                    (st, "application/json", Cow::Owned(json))
                }
            }
            ("GET", "/api/light-verify") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_light_verify()),
            ),
            ("POST", "/api/backup") | ("POST", "/api/export-mnemonic") => {
                if query_param(query, "password").is_some() {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"ok":false,"error":"passphrase must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b.trim())
                        .unwrap_or("");
                    let password = body_string_param(raw_body, "password").unwrap_or_default();
                    let from_wallet_page = http_guard::has_session_token(&req_text, &gw.csrf_token);
                    let (status, json) = gw.handle_backup(from_wallet_page, &password);
                    zeroize_string(password);
                    (status, "application/json", Cow::Owned(json))
                }
            }
            ("GET", "/api/backup") => (
                "405 Method Not Allowed",
                "application/json",
                Cow::Borrowed(crate::BACKUP_NEEDS_POST),
            ),
            ("POST", "/api/recover") => {
                if query_param(query, "words").is_some() || query_param(query, "password").is_some()
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"recovered":false,"error":"recovery words and passphrase must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let words = body_string_param(raw_body, "words").unwrap_or_default();
                    let pw = body_string_param(raw_body, "password");
                    let (st, json) = gw.handle_recover(&words, pw.as_deref());
                    zeroize_string(words);
                    if let Some(p) = pw {
                        zeroize_string(p);
                    }
                    (st, "application/json", Cow::Owned(json))
                }
            }
            ("POST", "/api/pay") => {
                let invoice = query_param(query, "invoice")
                    .map(percent_decode)
                    .unwrap_or_else(|| "POS-0001".to_owned());
                let to = query_param(query, "to")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_explicit_amount_or_chips(query) {
                    Ok(explicit_amt) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_pay(explicit_amt, &invoice, &to)),
                    ),
                    Err(why) => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Owned(format!(
                            r#"{{"accepted":false,"error":"{}"}}"#,
                            json_escape(why)
                        )),
                    ),
                }
            }
            ("POST", "/api/voucher/create") => {
                let memo = query_param(query, "memo")
                    .map(percent_decode)
                    .unwrap_or_default();
                match parse_amount_or_chips(query, 100) {
                    Some(amount) => (
                        "200 OK",
                        "application/json",
                        Cow::Owned(gw.handle_voucher_create(amount, &memo)),
                    ),
                    None => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"accepted":false,"error":"invalid or overflowing XCR amount"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/api/voucher/claim") => {
                if query_param(query, "uri").is_some() {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"accepted":false,"error":"voucher URI must be supplied in POST body, not URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let uri = body_string_param(raw_body, "uri").unwrap_or_default();
                    let resp = gw.handle_voucher_claim(&uri);
                    zeroize_string(uri);
                    ("200 OK", "application/json", Cow::Owned(resp))
                }
            }
            ("POST", "/api/scan-stealth") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.handle_scan_stealth()),
            ),
            ("POST", "/api/mine-epoch") | ("POST", "/api/faucet") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(
                    r#"{"info":"live P2P network mines continuous 60s epochs automatically"}"#,
                ),
            ),
            ("POST", "/api/vault/queue") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(
                    r#"{"queued":false,"error":"Savings Vault is only available in standalone practice mode; live on-chain vault RPC is not yet enabled"}"#,
                ),
            ),
            ("POST", "/api/vault/cancel") => (
                "200 OK",
                "application/json",
                Cow::Borrowed(
                    r#"{"cancelled":false,"error":"Savings Vault is only available in standalone practice mode; live on-chain vault RPC is not yet enabled"}"#,
                ),
            ),
            // The owner's view of the AI agent: its policy, budget and the payments waiting
            // for approval. Never reachable with the agent token (`crate::operator`).
            ("GET", "/api/agent") => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(crate::agent_pay::agent_overview_json(
                        &mut gw.agent_account,
                        now,
                    )),
                )
            }
            ("POST", "/api/agent/policy") => {
                let res = match crate::agent_pay::policy_from_query(&gw.agent_account.policy, query)
                {
                    Ok(policy) => match gw.agent_account.set_policy(policy) {
                        Ok(()) => Cow::Borrowed(r#"{"saved":true}"#),
                        Err(e) => Cow::Owned(format!(
                            r#"{{"saved":false,"error":"{}"}}"#,
                            crate::json_escape(&e.to_string())
                        )),
                    },
                    Err(e) => Cow::Owned(format!(
                        r#"{{"saved":false,"error":"{}"}}"#,
                        crate::json_escape(&e)
                    )),
                };
                ("200 OK", "application/json", res)
            }
            ("POST", "/api/agent/approve") => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let id = query_param(query, "id").unwrap_or("");
                match query_param(query, "decision") {
                    Some("approve") => {
                        let done = gw.agent_account.answer_approval(id, true, now);
                        (
                            "200 OK",
                            "application/json",
                            Cow::Owned(format!(r#"{{"answered":{done}}}"#)),
                        )
                    }
                    Some("decline") => {
                        let done = gw.agent_account.answer_approval(id, false, now);
                        (
                            "200 OK",
                            "application/json",
                            Cow::Owned(format!(r#"{{"answered":{done}}}"#)),
                        )
                    }
                    _ => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(
                            r#"{"answered":false,"error":"decision must be 'approve' or 'decline'"}"#,
                        ),
                    ),
                }
            }
            ("POST", "/mcp") => {
                if gw.unlocked_seed.is_none() {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Borrowed(WALLET_LOCKED_JSON),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let streams = gw.stream_hub();
                    let resp = crate::agent_pay::handle_mcp_jsonrpc_opt_gate(
                        raw_body,
                        &mut gw.agent_account,
                        gw.http402_gate.as_mut(),
                        streams.as_deref(),
                    );
                    (
                        "200 OK",
                        "application/json; charset=utf-8",
                        Cow::Owned(resp),
                    )
                }
            }
            ("GET", "/api/402/challenge") => {
                let Some(gate) = gw.http402_gate.as_mut() else {
                    conn.respond(
                        "503 Service Unavailable",
                        "application/json",
                        &extra_hdrs,
                        WALLET_LOCKED_JSON.as_bytes(),
                    );
                    continue;
                };
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_else(|| "/api/v1/resource".to_owned());
                if resource.is_empty()
                    || resource.len() > 512
                    || resource.chars().any(char::is_control)
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        Cow::Borrowed(r#"{"ok":false,"error":"invalid 402 resource path"}"#),
                    )
                } else {
                    let configured = gate.resource_price(&resource);
                    let has_caller_price = query_param(query, "amount").is_some()
                        || query_param(query, "chips").is_some();
                    let default_chips = 10u128;
                    let price = if has_caller_price {
                        parse_amount_or_chips(query, 0).unwrap_or(Amount::ZERO)
                    } else {
                        configured.unwrap_or_else(|| {
                            Amount::from_chips(default_chips).unwrap_or(Amount::ZERO)
                        })
                    };
                    if price.is_zero() {
                        (
                            "400 Bad Request",
                            "application/json",
                            Cow::Borrowed(
                                r#"{"ok":false,"error":"402 challenge amount must be greater than zero"}"#,
                            ),
                        )
                    } else if configured.is_some_and(|min_amt| price < min_amt) {
                        (
                            "400 Bad Request",
                            "application/json",
                            Cow::Borrowed(
                                r#"{"ok":false,"error":"requested amount is below configured resource price"}"#,
                            ),
                        )
                    } else {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        // GW-05: Never register unauthenticated 402 challenges in `gw.invoices`
                        // (reserved strictly for merchant checkouts).
                        let ch = gate.issue_challenge(&resource, price, now);
                        extra_hdrs = Cow::Owned(format!(
                            "{}WWW-Authenticate: {}\r\n",
                            http_guard::response_headers(surface, kind),
                            ch.to_www_authenticate_header()
                        ));
                        (
                            "402 Payment Required",
                            "application/json; charset=utf-8",
                            Cow::Owned(ch.to_json_body()),
                        )
                    }
                }
            }
            ("GET", "/api/402/verify") => {
                if gw.http402_gate.is_none() {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Borrowed(WALLET_LOCKED_JSON),
                    )
                } else {
                    // `X-XCR-Payment` first: on the wallet listener `Authorization` may be the
                    // operator's own `Bearer` token (`crate::operator`).
                    let auth = http_guard::header(&req_text, "x-xcr-payment")
                        .or_else(|| http_guard::header(&req_text, "authorization"))
                        .unwrap_or("");
                    let resource = query_param(query, "resource")
                        .map(percent_decode)
                        .unwrap_or_else(|| "/api/v1/resource".to_owned());
                    let Some(min_price) = parse_amount_or_chips(query, 1) else {
                        conn.respond(
                            "400 Bad Request",
                            "application/json",
                            &extra_hdrs,
                            br#"{"authorized":false,"error":"invalid or overflowing amount / chips"}"#,
                        );
                        continue;
                    };
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match crate::agent_pay::Http402Credential::parse_header(auth) {
                        Some(cred) => {
                            let Some(mac_check) = gw.http402_gate.as_ref().map(|gate| {
                                gate.check_credential_mac(&cred, &resource, min_price, now)
                            }) else {
                                conn.respond(
                                    "503 Service Unavailable",
                                    "application/json",
                                    &extra_hdrs,
                                    WALLET_LOCKED_JSON.as_bytes(),
                                );
                                continue;
                            };
                            match mac_check {
                                Err(e) => (
                                    "402 Payment Required",
                                    "application/json",
                                    Cow::Owned(format!(
                                        r#"{{"authorized":false,"error":"{}"}}"#,
                                        json_escape(e)
                                    )),
                                ),
                                Ok(required_bits) => {
                                    if gw.index.paid_towards(&cred.challenge_id) < required_bits {
                                        let can_force = gw.last_stealth_sweep.is_none_or(|t| {
                                            t.elapsed() >= Duration::from_millis(250)
                                        });
                                        let _ = gw.sweep_gateway_stealth_outputs(can_force);
                                    }
                                    let gross_settled = gw.index.paid_towards(&cred.challenge_id);
                                    let Some(redeem_res) = gw.http402_gate.as_mut().map(|gate| {
                                        gate.verify_and_redeem(
                                            &cred,
                                            &resource,
                                            min_price,
                                            gross_settled,
                                            now,
                                        )
                                    }) else {
                                        conn.respond(
                                            "503 Service Unavailable",
                                            "application/json",
                                            &extra_hdrs,
                                            WALLET_LOCKED_JSON.as_bytes(),
                                        );
                                        continue;
                                    };
                                    match redeem_res {
                                        Ok(()) => (
                                            "200 OK",
                                            "application/json",
                                            Cow::Owned(format!(
                                                r#"{{"authorized":true,"challenge_id":"{}","settled_bits":{gross_settled}}}"#,
                                                json_escape(&cred.challenge_id)
                                            )),
                                        ),
                                        Err(e) => (
                                            "402 Payment Required",
                                            "application/json",
                                            Cow::Owned(format!(
                                                r#"{{"authorized":false,"error":"{}"}}"#,
                                                json_escape(e)
                                            )),
                                        ),
                                    }
                                }
                            }
                        }
                        None => (
                            "402 Payment Required",
                            "application/json",
                            Cow::Borrowed(
                                r#"{"authorized":false,"error":"missing or malformed Authorization: XCR-402 header"}"#,
                            ),
                        ),
                    }
                }
            }
            // Metered streams paid by channel vouchers (crate::agent_stream).
            //
            // The stream itself is the one answer that is not written whole: the connection's own
            // thread (`crate::server`) passes the upstream on as vouchers pay for it, while this
            // loop keeps serving (the vouchers arrive here, at `/api/402/stream/voucher`).
            ("GET", "/api/402/stream") | ("POST", "/api/402/stream") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let refuse = |status: &'static str, why: &str| {
                    (
                        status,
                        "application/json",
                        Cow::Owned(format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why))),
                    )
                };
                match gw.stream_hub() {
                    None => refuse("404 Not Found", "this gateway sells no streams"),
                    Some(_) if !crate::http::is_http_1_1(&req_text) => refuse(
                        "505 HTTP Version Not Supported",
                        "a stream needs HTTP/1.1 (chunked transfer encoding)",
                    ),
                    Some(hub) => match hub.begin_streaming(&session) {
                        Err(why) => refuse("409 Conflict", why),
                        Ok(res) => {
                            let method = method.to_owned();
                            let content_type =
                                http_guard::header(&req_text, "content-type").map(str::to_owned);
                            let body = raw_body_bytes;
                            let headers = extra_hdrs.into_owned();
                            conn.take_over(move |stream| {
                                crate::agent_stream::serve_stream(
                                    &hub,
                                    &session,
                                    &res,
                                    stream,
                                    &method,
                                    content_type.as_deref(),
                                    &body,
                                    &headers,
                                );
                            });
                            continue;
                        }
                    },
                }
            }
            ("GET", "/api/402/stream/challenge") => {
                let resource = query_param(query, "resource")
                    .map(percent_decode)
                    .unwrap_or_default();
                match gw.stream_challenge(&resource) {
                    Some(ch) => {
                        extra_hdrs = Cow::Owned(format!(
                            "{}WWW-Authenticate: {}\r\n",
                            http_guard::response_headers(surface, kind),
                            ch.to_www_authenticate_header()
                        ));
                        (
                            "402 Payment Required",
                            "application/json; charset=utf-8",
                            Cow::Owned(ch.to_json_body()),
                        )
                    }
                    None => (
                        "404 Not Found",
                        "application/json",
                        Cow::Borrowed(r#"{"ok":false,"error":"no stream of that name"}"#),
                    ),
                }
            }
            ("POST", "/api/402/stream/open") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let (st, json) = gw.handle_stream_open(raw_body);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/402/stream/voucher") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_voucher(&session, raw_body);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/402/stream/close") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_close(&session);
                (st, "application/json", Cow::Owned(json))
            }
            ("GET", "/api/402/stream/status") => {
                let session = query_param(query, "session")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = gw.handle_stream_status(&session);
                (st, "application/json", Cow::Owned(json))
            }
            ("POST", "/api/shutdown") => {
                should_shutdown = true;
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"shutdown":true}"#),
                )
            }
            _ => (
                "404 Not Found",
                "application/json",
                Cow::Borrowed(r#"{"error":"not found"}"#),
            ),
        };

        conn.respond(status, content_type, &extra_hdrs, body.as_bytes());

        // New payments are looked for after a checkout poll is answered, never before it.
        if std::mem::take(&mut gw.sweep_wanted) {
            let _ = gw.sweep_gateway_stealth_outputs(false);
        }
        gw.sync_receipts(&mut receipt_desk);

        if should_shutdown {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const TEST_SECRET: &str = "whsec_live_wallet_regression_test_secret";

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xcr_gw_live_test_{tag}_{}_{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        let _ = std::fs::remove_dir_all(&d);
        xcr_sdk::owner_only::ensure_owner_only_dir(&d).unwrap();
        d
    }

    fn start_test_gw(
        wallet: &Path,
        options: LiveGatewayOptions,
    ) -> (SocketAddr, SocketAddr, crate::operator::OperatorToken) {
        let public = TcpListener::bind("127.0.0.1:0").unwrap();
        let owner = TcpListener::bind("127.0.0.1:0").unwrap();
        let public_addr = public.local_addr().unwrap();
        let wallet_addr = owner.local_addr().unwrap();
        let no_node = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let w = wallet.to_path_buf();
        thread::spawn(move || {
            let _ = serve_live_wallet_gateway_with_options(
                GatewayListeners::both(public, owner),
                &w,
                no_node,
                "devnet".into(),
                NetworkProfile::LocalDevnet,
                options,
            );
        });
        let tok_path = crate::operator::token_path_for_wallet(wallet, NetworkProfile::LocalDevnet);
        for _ in 0..2400 {
            if let Ok(token) = crate::operator::OperatorToken::read(&tok_path) {
                return (public_addr, wallet_addr, token);
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for operator token");
    }

    fn raw_http_with_host(
        addr: SocketAddr,
        method: &str,
        target: &str,
        host_hdr: &str,
        body: &[u8],
    ) -> (u16, String, String) {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let (h, b) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let code = h
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, h.to_owned(), b.to_owned())
    }

    fn stop_test_gw(wallet_addr: SocketAddr, token: &crate::operator::OperatorToken, dir: PathBuf) {
        let _ =
            crate::operator::operator_request(wallet_addr, token, "POST", "/api/shutdown", "", b"");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn locked_startup_returns_503_on_all_public_receive_and_checkout_endpoints() {
        let dir = temp_dir("gw01_locked_503");
        let wallet = dir.join("merchant.wallet");
        let sealed = xcr_sdk::encrypt_wallet_seed(&[0x5B; 32], "merchant-pw-123", [4u8; 16], 1)
            .expect("seal wallet");
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &sealed).unwrap();

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                initial_password: None,
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        let intent = crate::webhook::CheckoutIntent::sign(
            TEST_SECRET,
            "ORD-LOCK-1",
            1_000_000,
            now_secs() + 600,
        );
        for target in [
            "/.well-known/xcr-pay.json".to_owned(),
            format!("/api/invoice-uri?{}", intent.to_query()),
            "/api/qr.svg".to_owned(),
            "/api/receipt-key".to_owned(),
            "/api/pay-button?amount=1.00".to_owned(),
            "/api/checkout-status?inv=ORD-LOCK-1".to_owned(),
            "/api/402/challenge?resource=/v1/data".to_owned(),
            "/api/402/verify?resource=/v1/data".to_owned(),
        ] {
            let (code, body) = crate::http_request(public, "GET", &target).unwrap();
            assert_eq!(code, 503, "expected 503 on {target}, got {code}: {body}");
            assert!(
                body.contains("wallet is locked"),
                "expected 'wallet is locked' on {target}, got {body}"
            );
            assert!(!body.contains(&"00".repeat(32)));
        }

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn public_pay_button_rejects_to_override_and_ui_scripts_are_sound() {
        assert!(
            !crate::ui::WALLET_JS.contains(": CSRF_TOKEN")
                && !crate::ui::WALLET_JS.contains("(CSRF_TOKEN"),
            "wallet.js must not reference undefined CSRF_TOKEN"
        );
        assert!(
            crate::ui::WALLET_JS.contains("/api/htlc/lock?to="),
            "wallet.js lockHtlcSwap must pass to="
        );

        let dir = temp_dir("gw04_pay_btn");
        let wallet = dir.join("merchant.wallet");
        let mut plain = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
        plain.extend_from_slice(&[0x5C; 32]);
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &plain).unwrap();

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        let attacker = "ff".repeat(32);
        let (code, body) = crate::http_request(
            public,
            "GET",
            &format!("/api/pay-button?to={attacker}&amount=500.00"),
        )
        .unwrap();
        assert_eq!(code, 403, "{body}");
        assert!(!body.contains(&attacker));

        let (ok_code, ok_body) =
            crate::http_request(public, "GET", "/api/pay-button?amount=2.50").unwrap();
        assert_eq!(ok_code, 200, "{ok_body}");

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn http402_challenges_enforce_configured_prices_and_leave_invoices_unpolluted() {
        let dir = temp_dir("gw05_http402");
        let wallet = dir.join("merchant.wallet");
        let mut plain = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
        plain.extend_from_slice(&[0x5D; 32]);
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &plain).unwrap();

        let unit_wallet = dir.join("unit.wallet");
        let mut plain_unit = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
        plain_unit.extend_from_slice(&[0x5D; 32]);
        xcr_sdk::owner_only::write_owner_only_file(&unit_wallet, &plain_unit).unwrap();

        // Unit-verify 8,300 HTTP 402 challenges never touch gw.invoices (cap = 8,192).
        let mut gw = LiveWalletGateway::open(
            &unit_wallet,
            None,
            "127.0.0.1:9".parse().unwrap(),
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let now = now_secs();
        let gate = gw.http402_gate.as_mut().expect("unlocked gate");
        for i in 0..8_300 {
            let _ = gate.issue_challenge(&format!("/v1/item/{i}"), Amount::from_bits(10_000), now);
        }
        assert!(
            gw.invoices
                .register("SHOP-INV-1", 1_000_000, Some(now + 600), now)
                .is_ok(),
            "HTTP 402 challenges must never exhaust merchant invoice table"
        );

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                http402_prices: vec![("/v1/model".into(), Amount::from_chips(50).unwrap())],
                ..LiveGatewayOptions::default()
            },
        );

        // Underpriced caller ?amount=0.01 against 0.50 XCR configured resource is rejected:
        let (bad_code, bad_body) = crate::http_request(
            public,
            "GET",
            "/api/402/challenge?resource=/v1/model&amount=0.01",
        )
        .unwrap();
        assert_eq!(bad_code, 400, "{bad_body}");

        // Configured price succeeds with 402 Payment Required, and merchant checkout still opens:
        let (ch_code, ch_body) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/model").unwrap();
        assert_eq!(ch_code, 402, "{ch_body}");
        assert!(
            ch_body.contains(&format!(
                r#""amount_bits":{}"#,
                Amount::from_chips(50).unwrap().bits()
            )),
            "{ch_body}"
        );

        let intent =
            crate::webhook::CheckoutIntent::sign(TEST_SECRET, "ORD-402-OK", 250_000, now + 600);
        let (inv_code, inv_body) = crate::http_request(
            public,
            "GET",
            &format!("/api/invoice-uri?{}", intent.to_query()),
        )
        .unwrap();
        assert_eq!(inv_code, 200, "{inv_body}");

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn callback_hosts_wallet_csp_and_cookie_rpc_csrf_are_enforced() {
        let dir = temp_dir("gw12_gw14");
        let wallet = dir.join("merchant.wallet");
        let mut plain = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
        plain.extend_from_slice(&[0x5E; 32]);
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &plain).unwrap();

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        // GW-12: non-loopback Host upgrades cover-fee and receipt callbacks to https://,
        // including spoofed `127.0.0.1.attacker.example` prefix domains, and rejects `0.0.0.0`.
        let now = now_secs();
        let i1 =
            crate::webhook::CheckoutIntent::sign(TEST_SECRET, "ORD-HTTPS-1", 100_000, now + 600);
        let (c1, _, b1) = raw_http_with_host(
            public,
            "GET",
            &format!("/api/invoice-uri?{}&cover=1&receipt=1", i1.to_query()),
            "127.0.0.1.shop.example",
            b"",
        );
        assert_eq!(c1, 200, "{b1}");
        assert!(
            b1.contains("https%3A%2F%2F127.0.0.1.shop.example%2Fapi%2Fcover-fee")
                || b1.contains("https://127.0.0.1.shop.example/api/cover-fee"),
            "expected https cover-fee callback, got {b1}"
        );
        assert!(
            !b1.contains("http%3A%2F%2F127.0.0.1.shop.example")
                && !b1.contains("http://127.0.0.1.shop.example"),
            "must never downgrade non-loopback domain to cleartext http: {b1}"
        );

        let (cf_bad, _, _) =
            raw_http_with_host(public, "POST", "/api/cover-fee", "0.0.0.0:8080", b"{}");
        assert_eq!(cf_bad, 400);

        // GW-14: Log in to obtain browser session cookie; verify CSP & X-Frame-Options on GET /,
        // and verify cookie-authenticated POST /rpc requires X-XCR-CSRF.
        let (login_code, login_hdrs, _) = crate::http_exchange(
            owner,
            "POST",
            "/api/login",
            &format!("Authorization: Bearer {}\r\n", token.as_str()),
            b"",
        )
        .unwrap();
        assert_eq!(login_code, 200);
        let cookie_kv = login_hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("set-cookie")
                    .then(|| v.trim().split(';').next().unwrap_or("").to_owned())
            })
            .expect("Set-Cookie header");

        let (root_code, root_hdrs, root_body) =
            crate::http_exchange(owner, "GET", "/", &format!("Cookie: {cookie_kv}\r\n"), b"")
                .unwrap();
        assert_eq!(root_code, 200);
        let hdrs_lc = root_hdrs.to_ascii_lowercase();
        assert!(hdrs_lc.contains("content-security-policy:"), "{root_hdrs}");
        assert!(hdrs_lc.contains("script-src 'self'"), "{root_hdrs}");
        assert!(hdrs_lc.contains("style-src 'self'"), "{root_hdrs}");
        assert!(
            !hdrs_lc.contains("'unsafe-inline'"),
            "wallet CSP must not allow unsafe-inline: {root_hdrs}"
        );
        assert!(hdrs_lc.contains("x-frame-options: deny"), "{root_hdrs}");

        // External /wallet.js and /wallet.css serve cleanly for authenticated wallet sessions
        // and stay hidden (404) on the public surface.
        let (js_code, _, js_body) = crate::http_exchange(
            owner,
            "GET",
            "/wallet.js",
            &format!("Cookie: {cookie_kv}\r\n"),
            b"",
        )
        .unwrap();
        assert_eq!(js_code, 200);
        assert!(js_body.contains("document.addEventListener('click'"));
        let (css_code, _, css_body) = crate::http_exchange(
            owner,
            "GET",
            "/wallet.css",
            &format!("Cookie: {cookie_kv}\r\n"),
            b"",
        )
        .unwrap();
        assert_eq!(css_code, 200);
        assert!(css_body.contains(".credchip"));
        assert_eq!(
            crate::http_request(public, "GET", "/wallet.js").unwrap().0,
            404
        );
        assert_eq!(
            crate::http_request(public, "GET", "/wallet.css").unwrap().0,
            404
        );

        // Unauthenticated GET /healthz returns 200 {"ok":true} on both surfaces, while still
        // rejecting cross-site browser probes on the loopback wallet listener.
        let (pub_hz, pub_hz_body) = crate::http_request(public, "GET", "/healthz").unwrap();
        assert_eq!((pub_hz, pub_hz_body.as_str()), (200, r#"{"ok":true}"#));
        let (own_hz, own_hz_body) = crate::http_request(owner, "GET", "/healthz").unwrap();
        assert_eq!((own_hz, own_hz_body.as_str()), (200, r#"{"ok":true}"#));
        let (evil_hz, _, _) = crate::http_exchange(
            owner,
            "GET",
            "/healthz",
            "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\n",
            b"",
        )
        .unwrap();
        assert_eq!(evil_hz, 403);

        let csrf = root_body
            .split(r#"name="xcr-csrf" content=""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("extract CSRF token from wallet HTML");

        // Cookie-authenticated POST /rpc WITHOUT X-XCR-CSRF -> 403 Forbidden:
        let (rpc_no_csrf, _, _) = crate::http_exchange(
            owner,
            "POST",
            "/rpc",
            &format!("Cookie: {cookie_kv}\r\nContent-Type: application/json\r\n"),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
        )
        .unwrap();
        assert_eq!(rpc_no_csrf, 403);

        // Cookie-authenticated POST /rpc WITH X-XCR-CSRF -> 200 OK:
        let (rpc_with_csrf, _, _) = crate::http_exchange(
            owner,
            "POST",
            "/rpc",
            &format!(
                "Cookie: {cookie_kv}\r\nX-XCR-CSRF: {csrf}\r\nContent-Type: application/json\r\n"
            ),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
        )
        .unwrap();
        assert_eq!(rpc_with_csrf, 200);

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn wallet_lock_scrubs_keys_and_secret_query_params_are_rejected() {
        let dir = temp_dir("c1_c2_lock_and_secrets");
        let wallet = dir.join("owner.wallet");
        let sealed = xcr_sdk::encrypt_wallet_seed(&[0x6B; 32], "owner-pass-77", [8u8; 16], 1)
            .expect("seal wallet");
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &sealed).unwrap();

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                initial_password: Some("owner-pass-77".into()),
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        // Unlocked: /api/402/challenge returns 402 and /mcp initialize returns 200.
        let (c_pre, _) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/test").unwrap();
        assert_eq!(c_pre, 402);
        let (mcp_pre, mcp_pre_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/mcp",
            "Content-Type: application/json\r\n",
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        )
        .unwrap();
        assert_eq!(mcp_pre, 200, "{mcp_pre_body}");

        // C-2: GET /api/qr.svg rejects raw bearer voucher secrets in query strings, while
        // POST /api/qr.svg with JSON body renders SVG cleanly.
        let (qr_bad, _) = crate::operator::operator_request(
            owner,
            &token,
            "GET",
            "/api/qr.svg?data=xcr%3A%2F%2Fclaim%23deadbeef",
            "",
            b"",
        )
        .unwrap();
        assert_eq!(qr_bad, 400);
        let (qr_post, qr_svg) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/api/qr.svg",
            "Content-Type: application/json\r\n",
            br#"{"data":"xcr://claim#deadbeef"}"#,
        )
        .unwrap();
        assert_eq!(qr_post, 200);
        assert!(qr_svg.contains("<svg"), "{qr_svg}");

        // Secret query parameters must be rejected with 400 Bad Request.
        for bad_target in [
            "/api/wallet/unlock?password=owner-pass-77",
            "/api/recover?words=abandon",
            "/api/shamir/combine?shares=xcrshare1_00",
            "/api/voucher/claim?uri=xcr%3A%2F%2Fclaim%2300",
        ] {
            let (code, body) =
                crate::operator::operator_request(owner, &token, "POST", bad_target, "", b"")
                    .unwrap();
            assert_eq!(code, 400, "{bad_target}: {body}");
        }

        // C-1: Lock wallet -> /mcp and /api/402/challenge and /.well-known/xcr-pay.json fail closed with 503.
        let (lk, _) =
            crate::operator::operator_request(owner, &token, "POST", "/api/wallet/lock", "", b"")
                .unwrap();
        assert_eq!(lk, 200);
        let (c_locked, _) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/test").unwrap();
        assert_eq!(c_locked, 503);
        let (wk_locked, _) =
            crate::http_request(public, "GET", "/.well-known/xcr-pay.json").unwrap();
        assert_eq!(wk_locked, 503);
        let (mcp_locked, _) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/mcp",
            "Content-Type: application/json\r\n",
            br#"{"jsonrpc":"2.0","id":2,"method":"initialize"}"#,
        )
        .unwrap();
        assert_eq!(mcp_locked, 503);

        // Unlock via POST JSON body restores service cleanly.
        let (unlk, unlk_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/api/wallet/unlock",
            "Content-Type: application/json\r\n",
            br#"{"password":"owner-pass-77"}"#,
        )
        .unwrap();
        assert_eq!(unlk, 200, "{unlk_body}");
        let (c_post, _) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/test").unwrap();
        assert_eq!(c_post, 402);

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn live_wallet_intake_cap_allows_slh_dsa_256s_and_rejects_over_256_kib() {
        const { assert!(MAX_LIVE_WALLET_REQUEST_BYTES >= 256 * 1024) };
        assert_eq!(MAX_LIVE_WALLET_REQUEST_BYTES, 256 * 1024);

        let dir = temp_dir("slh_dsa_256s_live_wallet_body_cap");
        let wallet = dir.join("owner.wallet");
        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        // ~128 KiB POST /api/relay body passes HTTP intake (reaches relay handler, NOT 413).
        let medium = " ".repeat(128 * 1024);
        let (med_code, _, med_body) = crate::http_exchange(
            public,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            medium.as_bytes(),
        )
        .unwrap();
        assert_ne!(
            med_code, 413,
            "128 KiB body must not be rejected as 413 on live_wallet: {med_body}"
        );
        assert_eq!(med_code, 400, "{med_body}");
        assert!(med_body.contains("nothing to pass on"), "{med_body}");

        // > 256 KiB POST body is rejected with 413 Payload Too Large.
        let oversized = vec![b'a'; MAX_LIVE_WALLET_REQUEST_BYTES + 1];
        let (over_code, _, over_body) = crate::http_exchange(
            public,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            &oversized,
        )
        .unwrap();
        assert_eq!(over_code, 413, "{over_body}");

        stop_test_gw(owner, &token, dir);
    }
}
