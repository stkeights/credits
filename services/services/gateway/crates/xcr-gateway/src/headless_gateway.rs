// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Headless HTTP/1.1 server for Merchant POS, HMAC webhooks, `HTTP 402` challenges, metered
//! payment-channel streams, `MCP` AI-agent spending guardrails, offline transaction relay, and
//! operator Bearer administration.
//!
//! No HTML browser wallet UI is served here (`GET /` returns `404` on both listeners); the
//! loopback browser wallet lives in `xcr-web-wallet`.

use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_http_kit::http_guard::{self, Endpoint};
use xcr_http_kit::jsonrpc::handle_jsonrpc_post;
use xcr_http_kit::operator::{
    OperatorToken, admit_operator, agent_token_path_for_wallet, gate_for, token_path_for_wallet,
};
use xcr_http_kit::{
    GatewayListeners, GatewayMetrics, Incoming, Intake, PROMETHEUS_CONTENT_TYPE, ShutdownSignal,
    Surface, check_csrf_request_allowed, generate_csrf_token, healthz_json, is_http_1_1,
    json_escape, log_event, percent_decode, query_param,
};
use xcr_http402::micropass::EMBED_MICROPASS_JS;
use xcr_http402::{
    HEADER_STREAM_VOUCHER, Http402Challenge, Http402Credential, PaidProxyConfig, PaymentMode,
    StreamResource, agent_overview_json, extract_raw_headers, forward_paid_request,
    handle_mcp_jsonrpc_opt_gate, policy_from_query, serve_stream,
};
use xcr_merchant_pos::outbox::WebhookOutbox;
use xcr_merchant_pos::{
    EMBED_CHECKOUT_JS, ReceiptDesk, check_webhook_secret, check_webhook_url,
    sponsor_covered_payment,
};
use xcr_primitives::Amount;
#[cfg(test)]
use xcr_primitives::Hash32;
use xcr_sdk::{PaymentRequestUri, QrCode, format_pay_button_json, format_well_known_pay_json};
use xcr_tx_broadcaster::{RelayDesk, handle as handle_relay, spawn_retry_thread_with_shutdown};

use crate::headless_session::{
    HeadlessGateway, body_string_param, parse_amount_or_chips, request_host,
};

const WALLET_LOCKED_JSON: &str = r#"{"accepted":false,"ok":false,"error":"wallet is locked"}"#;
/// Maximum HTTP request size (`256 KiB`) accepted by the headless gateway across both proxy and
/// non-proxy routes, sizing for `SLH-DSA-256s` cheques, vouchers, fee-cover requests, swap offers,
/// and `/api/relay` payloads while remaining strictly DoS-bounded.
pub const MAX_GATEWAY_REQUEST_BYTES: usize = 256 * 1024;

/// Options for [`serve_headless_gateway`] / [`serve_live_wallet_gateway_with_options`].
#[derive(Clone, Default)]
pub struct LiveGatewayOptions {
    pub initial_password: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_secret: String,
    pub stream_resources: Vec<StreamResource>,
    pub http402_prices: Vec<(String, Amount)>,
    pub operator_token: Option<OperatorToken>,
    pub paid_proxy: Option<PaidProxyConfig>,
    /// When `true`, exposes Prometheus text metrics on the public `--http` listener (`GET /metrics`).
    /// The loopback operator listener (`--admin-http`) always serves `GET /metrics` once authenticated.
    pub enable_public_metrics: bool,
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
            .field("paid_proxy", &self.paid_proxy)
            .field("enable_public_metrics", &self.enable_public_metrics)
            .finish()
    }
}

/// Alias for [`LiveGatewayOptions`] naming the headless gateway configuration explicitly.
pub type HeadlessGatewayOptions = LiveGatewayOptions;

/// Serves the headless Merchant POS, HTTP 402, stream, relay, and operator gateway.
pub fn serve_headless_gateway(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: HeadlessGatewayOptions,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_shutdown(
        listeners,
        wallet_path,
        node_addr,
        network_label,
        network,
        options,
        ShutdownSignal::new(),
    )
}

/// Serves the headless gateway until `POST /api/shutdown` or `shutdown` is triggered, then drains
/// in-flight connections and flushes accumulated payment-channel vouchers and stream income.
pub fn serve_headless_gateway_with_shutdown(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: HeadlessGatewayOptions,
    shutdown: ShutdownSignal,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_shutdown(
        listeners,
        wallet_path,
        node_addr,
        network_label,
        network,
        options,
        shutdown,
    )
}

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
            paid_proxy: None,
            enable_public_metrics: false,
        },
    )
}

pub fn serve_live_wallet_gateway_with_options(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: LiveGatewayOptions,
) -> io::Result<()> {
    serve_live_wallet_gateway_with_shutdown(
        listeners,
        wallet_path,
        node_addr,
        network_label,
        network,
        options,
        ShutdownSignal::new(),
    )
}

pub fn serve_live_wallet_gateway_with_shutdown(
    listeners: GatewayListeners,
    wallet_path: &Path,
    node_addr: SocketAddr,
    network_label: String,
    network: NetworkProfile,
    options: LiveGatewayOptions,
    shutdown: ShutdownSignal,
) -> io::Result<()> {
    let LiveGatewayOptions {
        mut initial_password,
        webhook_url,
        webhook_secret,
        stream_resources,
        http402_prices,
        operator_token,
        paid_proxy,
        enable_public_metrics,
    } = options;
    if let Some(ref proxy_cfg) = paid_proxy {
        proxy_cfg
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    }
    if webhook_url.is_some() || !webhook_secret.is_empty() {
        check_webhook_secret(&webhook_secret)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    if let Some(url) = &webhook_url {
        check_webhook_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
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

    let mut gw = HeadlessGateway::open(
        wallet_path,
        initial_password.as_deref(),
        node_addr,
        network_label,
        network,
    )?;
    if let Some(pw) = initial_password.take() {
        let mut bytes = pw.into_bytes();
        xcr_crypto::zeroize_bytes(&mut bytes);
    }
    gw.webhook = match webhook_url {
        Some(url) => Some(WebhookOutbox::start(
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
    gw.paid_proxy = paid_proxy;
    gw.sync_http402_gate_prices();

    let csrf_token = generate_csrf_token();
    let relay_desk = Arc::new(Mutex::new(RelayDesk::new(
        node_addr,
        Some(xcr_wallet::sidecar_path_for_network(
            wallet_path,
            network,
            "relay-queue",
        )),
        network,
    )));
    spawn_retry_thread_with_shutdown(Arc::clone(&relay_desk), shutdown.clone());

    gw.record_stream_income();
    let public_addr_str = listeners
        .public_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|| String::from("off"));
    let wallet_addr = listeners.wallet_addr();
    let admin_addr_str = wallet_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| String::from("off"));
    let intake = Intake::start_gateway(listeners, MAX_GATEWAY_REQUEST_BYTES)?;
    let metrics = GatewayMetrics::default();
    let mut gate = gate_for(
        wallet_addr,
        operator_token,
        &token_path_for_wallet(wallet_path, network),
    )?;
    if let Some(gate) = gate.as_mut() {
        gate.set_agent_token(OperatorToken::issue(&agent_token_path_for_wallet(
            wallet_path,
            network,
        ))?);
    }
    let mut receipt_desk =
        ReceiptDesk::start(crate::merchant::receipts_path(wallet_path), node_addr);
    gw.sync_receipts(&mut receipt_desk);

    log_event(
        "info",
        "gateway.started",
        &[
            ("mode", "headless"),
            ("network", network.chain_id()),
            ("public", &public_addr_str),
            ("admin", &admin_addr_str),
        ],
    );

    while !shutdown.is_triggered() {
        let Some(Incoming {
            request: req_text,
            body: raw_body_bytes,
            peer: peer_addr,
            surface,
            mut conn,
        }) = intake.next_timeout(Duration::from_millis(200))
        else {
            continue;
        };
        gw.record_stream_income();
        gw.sync_receipts(&mut receipt_desk);
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let full_target = parts.next().unwrap_or("/");
        let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

        let is_paid_proxy_route = surface == Surface::Public
            && !is_reserved_gateway_path(path)
            && gw
                .paid_proxy
                .as_ref()
                .is_some_and(|cfg| cfg.matches_mount_prefix(path));

        let kind = match http_guard::admit_with(
            surface,
            method,
            path,
            &req_text,
            peer_addr.ip(),
            |m, p| {
                if is_paid_proxy_route {
                    Endpoint::Shop { cors: true }
                } else if enable_public_metrics && m == "GET" && p == "/metrics" {
                    Endpoint::Shop { cors: false }
                } else {
                    http_guard::endpoint(m, p)
                }
            },
        ) {
            Ok(kind) => kind,
            Err((status, why)) => {
                metrics.record_http_status(status);
                let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
                conn.respond(
                    status,
                    "application/json",
                    http_guard::response_headers(surface, Endpoint::Wallet),
                    body.as_bytes(),
                );
                continue;
            }
        };
        let Some(operator_bearer) = admit_operator(
            &mut gate,
            surface,
            method,
            path,
            &req_text,
            &mut conn,
            http_guard::response_headers(surface, kind),
        ) else {
            metrics.record_http_status("401 Unauthorized");
            continue;
        };
        let mut extra_hdrs = Cow::Borrowed(http_guard::response_headers(surface, kind));

        if path.starts_with("/api/relay") {
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            if method == "POST" && path == "/api/relay" {
                metrics.record_relay_submission();
            }
            if let Some((status, json)) = handle_relay(&relay_desk, method, path, query, body) {
                metrics.record_http_status(status);
                conn.respond(status, "application/json", &extra_hdrs, json.as_bytes());
                continue;
            }
        }

        if is_paid_proxy_route && let Some(proxy_cfg) = gw.paid_proxy.clone() {
            handle_paid_proxy_request(
                &mut gw,
                &mut receipt_desk,
                &metrics,
                &proxy_cfg,
                surface,
                kind,
                method,
                full_target,
                path,
                &req_text,
                &raw_body_bytes,
                &mut conn,
            );
            continue;
        }

        if method == "POST"
            && kind == Endpoint::Wallet
            && !operator_bearer
            && !check_csrf_request_allowed(&req_text, &csrf_token)
        {
            metrics.record_http_status("403 Forbidden");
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
            ("GET", "/healthz") => {
                metrics.record_healthz_check();
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(healthz_json("headless", Some(gw.unlocked_seed.is_none()))),
                )
            }
            ("GET", "/metrics") => (
                "200 OK",
                PROMETHEUS_CONTENT_TYPE,
                Cow::Owned(metrics.render_prometheus("headless")),
            ),
            ("POST", "/rpc") => {
                let http_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post(http_body, gw.node_addr)),
                )
            }
            ("GET", "/embed/xcr-checkout.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_CHECKOUT_JS),
            ),
            ("GET", "/embed/xcr-micropass.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EMBED_MICROPASS_JS),
            ),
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
                    let status = gw.checkout_status_json(&inv, query);
                    ("200 OK", "application/json", Cow::Owned(status))
                }
            }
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
                if operator_bearer || check_csrf_request_allowed(&req_text, &csrf_token) {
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
                let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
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
                    let seed_bytes = gw.unlocked_seed.as_ref().map(|s| *s.as_bytes());
                    let chain = gw.unlocked_seed.as_ref().map(|s| s.chain_domain());
                    let out = sponsor_covered_payment(
                        seed_bytes.as_ref(),
                        chain,
                        gw.account_addr,
                        gw.node_addr,
                        body,
                    );
                    if let (Some(seed), Some((amt, payer, memo))) = (seed_bytes, out.settled) {
                        gw.record_income(&seed, "received", amt, payer.clone(), &memo);
                        gw.notify_webhook(amt, payer, memo, true);
                    }
                    ("200 OK", "application/json", Cow::Owned(out.json))
                }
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
                        let cover = query_param(query, "cover").is_some_and(|v| v == "1");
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
                    if surface == Surface::Public && query_param(query, "to").is_some() {
                        (
                            "403 Forbidden",
                            "application/json; charset=utf-8",
                            Cow::Borrowed(
                                r#"{"accepted":false,"error":"destination override (?to=) is not permitted on public pay-button"}"#,
                            ),
                        )
                    } else {
                        let to = match surface {
                            Surface::Wallet => query_param(query, "to")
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
            ("POST", "/api/wallet/lock") => {
                gw.lock(&mut receipt_desk);
                log_event("info", "wallet.locked", &[("mode", "headless")]);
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
                            r#"{"ok":false,"error":"send wallet passphrases in the POST request body, never in the URL query string"}"#,
                        ),
                    )
                } else {
                    let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let mut pw = body_string_param(raw_body, "password").unwrap_or_default();
                    let mut cur_pw = body_string_param(raw_body, "current_password");
                    let (st, json) =
                        gw.handle_unlock_or_encrypt(peer_addr.ip(), &pw, cur_pw.as_deref());
                    let mut pw_bytes = std::mem::take(&mut pw).into_bytes();
                    xcr_crypto::zeroize_bytes(&mut pw_bytes);
                    if let Some(c) = cur_pw.take() {
                        let mut cb = c.into_bytes();
                        xcr_crypto::zeroize_bytes(&mut cb);
                    }
                    (st, "application/json", Cow::Owned(json))
                }
            }
            ("POST", "/api/scan-stealth") => (
                "200 OK",
                "application/json",
                Cow::Owned(gw.sweep_gateway_stealth_outputs(true)),
            ),
            ("GET", "/api/agent") => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(agent_overview_json(&mut gw.agent_account, now)),
                )
            }
            ("POST", "/api/agent/policy") => {
                let res = match policy_from_query(&gw.agent_account.policy, query) {
                    Ok(policy) => match gw.agent_account.set_policy(policy) {
                        Ok(()) => Cow::Borrowed(r#"{"saved":true}"#),
                        Err(e) => Cow::Owned(format!(
                            r#"{{"saved":false,"error":"{}"}}"#,
                            json_escape(&e.to_string())
                        )),
                    },
                    Err(e) => Cow::Owned(format!(
                        r#"{{"saved":false,"error":"{}"}}"#,
                        json_escape(&e)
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
                    let resp = handle_mcp_jsonrpc_opt_gate(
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
                        match parse_amount_or_chips(query, 0) {
                            Some(a) => a,
                            None => {
                                conn.respond(
                                    "400 Bad Request",
                                    "application/json",
                                    &extra_hdrs,
                                    br#"{"ok":false,"error":"invalid or out-of-range amount / chips parameter"}"#,
                                );
                                continue;
                            }
                        }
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
                            br#"{"authorized":false,"error":"invalid or out-of-range amount / chips parameter"}"#,
                        );
                        continue;
                    };
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match Http402Credential::parse_header(auth) {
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
                                metrics.record_http_status("503 Service Unavailable");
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
                                        metrics.record_http_status("503 Service Unavailable");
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
                    Some(_) if !is_http_1_1(&req_text) => refuse(
                        "505 HTTP Version Not Supported",
                        "a stream needs HTTP/1.1 (chunked transfer encoding)",
                    ),
                    Some(hub) => match hub.begin_streaming(&session) {
                        Err(why) => refuse("409 Conflict", why),
                        Ok(res) => {
                            let method = method.to_owned();
                            let content_type =
                                http_guard::header(&req_text, "content-type").map(str::to_owned);
                            let body = raw_body_bytes.clone();
                            let headers = extra_hdrs.into_owned();
                            conn.take_over(move |stream| {
                                serve_stream(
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
                if st == "200 OK" {
                    metrics.record_voucher_accepted();
                } else {
                    metrics.record_voucher_rejected();
                }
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
                if let Some(ref hub) = gw.stream_hub {
                    hub.flush_proxy_vouchers();
                }
                gw.record_stream_income();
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

        metrics.record_http_status(status);
        conn.respond(status, content_type, &extra_hdrs, body.as_bytes());

        if std::mem::take(&mut gw.sweep_wanted) {
            let _ = gw.sweep_gateway_stealth_outputs(false);
        }
        gw.sync_receipts(&mut receipt_desk);

        if should_shutdown {
            break;
        }
    }

    // Stop accepting new sockets and drain in-flight connections before final flush.
    drop(intake);
    if let Some(ref hub) = gw.stream_hub {
        hub.flush_proxy_vouchers();
    }
    gw.record_stream_income();
    gw.sync_receipts(&mut receipt_desk);
    log_event("info", "gateway.shutdown", &[("mode", "headless")]);
    Ok(())
}

fn is_reserved_gateway_path(path: &str) -> bool {
    matches!(
        path,
        "/healthz"
            | "/metrics"
            | "/rpc"
            | "/mcp"
            | "/login"
            | "/micropass"
            | "/api"
            | "/embed"
            | "/.well-known"
    ) || path.starts_with("/api/")
        || path.starts_with("/embed/")
        || path.starts_with("/.well-known/")
}

fn format_paid_proxy_402_json(ch: &Http402Challenge, err: Option<&str>) -> String {
    let www_auth = ch.to_www_authenticate_header();
    let payment_uri = PaymentRequestUri::new(ch.recipient.clone())
        .with_amount(ch.amount)
        .with_invoice(ch.challenge_id.clone())
        .to_uri();
    let err_part = match err {
        Some(why) => format!(r#","authorized":false,"error":"{}""#, json_escape(why)),
        None => String::new(),
    };
    format!(
        r#"{{"status":402,"scheme":"XCR-402","challenge_id":"{}","challenge":"{}","www_authenticate":"{}","resource":"{}","recipient":"{}","pay_to":"{}","amount":"{}","amount_bits":{},"price_bits":{},"network":"{}","expires_unix":{},"mac":"{}","payment_uri":"{}"{}}}"#,
        json_escape(&ch.challenge_id),
        json_escape(&www_auth),
        json_escape(&www_auth),
        json_escape(&ch.resource),
        json_escape(&ch.recipient),
        json_escape(&ch.recipient),
        ch.amount.format_symbolic(),
        ch.amount.bits(),
        ch.amount.bits(),
        json_escape(&ch.network),
        ch.expires_unix,
        json_escape(&ch.mac_hex),
        json_escape(&payment_uri),
        err_part,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_paid_proxy_request(
    gw: &mut HeadlessGateway,
    receipt_desk: &mut ReceiptDesk,
    metrics: &GatewayMetrics,
    proxy_cfg: &PaidProxyConfig,
    surface: Surface,
    kind: Endpoint,
    method: &str,
    full_target: &str,
    _raw_path: &str,
    req_text: &str,
    req_body: &[u8],
    conn: &mut xcr_http_kit::server::Conn,
) {
    let base_hdrs = http_guard::response_headers(surface, kind);

    // Answer browser CORS preflight without requiring a 402 payment.
    if method == "OPTIONS"
        && http_guard::header(req_text, "access-control-request-method").is_some()
    {
        let cors_hdrs = format!(
            "{base_hdrs}Access-Control-Allow-Methods: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-XCR-Payment, {HEADER_STREAM_VOUCHER}\r\nAccess-Control-Expose-Headers: WWW-Authenticate\r\n"
        );
        metrics.record_http_status("204 No Content");
        conn.respond("204 No Content", "text/plain", &cors_hdrs, b"");
        return;
    }

    // Validate request target and incoming header structure before issuing challenges or
    // redeeming single-use credentials so traversal/smuggling attempts fail with 400 immediately.
    if let Err(err) = proxy_cfg.upstream_target_for(full_target) {
        let json = format!(
            r#"{{"ok":false,"error":"{}"}}"#,
            json_escape(&err.to_string())
        );
        metrics.record_http_status(err.http_status());
        conn.respond(
            err.http_status(),
            "application/json",
            base_hdrs,
            json.as_bytes(),
        );
        return;
    }
    let (canon_path, _) = match xcr_http402::split_and_validate_target(full_target) {
        Ok(v) => v,
        Err(err) => {
            let json = format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&err.to_string())
            );
            metrics.record_http_status(err.http_status());
            conn.respond(
                err.http_status(),
                "application/json",
                base_hdrs,
                json.as_bytes(),
            );
            return;
        }
    };
    let path = canon_path.as_str();
    let raw_headers = match extract_raw_headers(req_text) {
        Ok(h) => h,
        Err(err) => {
            let json = format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&err.to_string())
            );
            metrics.record_http_status(err.http_status());
            conn.respond(
                err.http_status(),
                "application/json",
                base_hdrs,
                json.as_bytes(),
            );
            return;
        }
    };
    let Some(required_price) = proxy_cfg.price_for_path(path) else {
        metrics.record_http_status("400 Bad Request");
        conn.respond(
            "400 Bad Request",
            "application/json",
            base_hdrs,
            br#"{"ok":false,"error":"invalid paid proxy request path"}"#,
        );
        return;
    };

    if gw.http402_gate.is_none() {
        metrics.record_http_status("503 Service Unavailable");
        conn.respond(
            "503 Service Unavailable",
            "application/json",
            base_hdrs,
            WALLET_LOCKED_JSON.as_bytes(),
        );
        return;
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let send_402 = |gw: &mut HeadlessGateway,
                    conn: &mut xcr_http_kit::server::Conn,
                    err: Option<&str>| {
        let Some(gate) = gw.http402_gate.as_mut() else {
            metrics.record_http_status("503 Service Unavailable");
            conn.respond(
                "503 Service Unavailable",
                "application/json",
                base_hdrs,
                WALLET_LOCKED_JSON.as_bytes(),
            );
            return;
        };
        let ch = gate.issue_challenge(path, required_price, now);
        let hdrs = format!(
            "{base_hdrs}Access-Control-Expose-Headers: WWW-Authenticate\r\nWWW-Authenticate: {}\r\n",
            ch.to_www_authenticate_header()
        );
        let body = format_paid_proxy_402_json(&ch, err);
        metrics.record_http_status("402 Payment Required");
        conn.respond(
            "402 Payment Required",
            "application/json; charset=utf-8",
            &hdrs,
            body.as_bytes(),
        );
    };

    let voucher_hdr = http_guard::header(req_text, HEADER_STREAM_VOUCHER)
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let auth_hdr = http_guard::header(req_text, "x-xcr-payment")
        .or_else(|| http_guard::header(req_text, "authorization"))
        .map(str::trim)
        .filter(|v| !v.is_empty());

    let (paid_bits, payment_id, payment_mode) =
        if let Some(voucher_uri) = voucher_hdr {
            let Some(hub) = gw.proxy_stream_hub() else {
                metrics.record_http_status("503 Service Unavailable");
                conn.respond(
                    "503 Service Unavailable",
                    "application/json",
                    base_hdrs,
                    WALLET_LOCKED_JSON.as_bytes(),
                );
                return;
            };
            match hub.redeem_proxy_voucher(voucher_uri, required_price.bits(), path, now) {
                Ok((channel_id, delta_bits)) => {
                    metrics.record_voucher_accepted();
                    (delta_bits, channel_id.to_hex(), PaymentMode::PaymentChannel)
                }
                Err(why) => {
                    metrics.record_voucher_rejected();
                    log_event(
                        "warn",
                        "proxy.voucher_rejected",
                        &[("path", path), ("error", &why)],
                    );
                    send_402(gw, conn, Some(&why));
                    return;
                }
            }
        } else if let Some(raw_auth) = auth_hdr {
            let Some(cred) = Http402Credential::parse_header(raw_auth) else {
                send_402(
                    gw,
                    conn,
                    Some("missing or malformed Authorization: XCR-402 header"),
                );
                return;
            };
            let Some(mac_res) = gw
                .http402_gate
                .as_ref()
                .map(|gate| gate.check_credential_mac(&cred, path, required_price, now))
            else {
                metrics.record_http_status("503 Service Unavailable");
                conn.respond(
                    "503 Service Unavailable",
                    "application/json",
                    base_hdrs,
                    WALLET_LOCKED_JSON.as_bytes(),
                );
                return;
            };
            let min_bits = match mac_res {
                Ok(bits) => bits,
                Err(why) => {
                    send_402(gw, conn, Some(why));
                    return;
                }
            };
            if gw.index.paid_towards(&cred.challenge_id) < min_bits {
                // Respect STEALTH_SWEEP_DEBOUNCE (force = false) to prevent sweep-amplification DoS.
                let _ = gw.sweep_gateway_stealth_outputs(false);
                gw.sync_receipts(receipt_desk);
            }
            let gross_settled = gw.index.paid_towards(&cred.challenge_id);
            let Some(redeem_res) = gw.http402_gate.as_mut().map(|gate| {
                gate.verify_and_redeem(&cred, path, required_price, gross_settled, now)
            }) else {
                metrics.record_http_status("503 Service Unavailable");
                conn.respond(
                    "503 Service Unavailable",
                    "application/json",
                    base_hdrs,
                    WALLET_LOCKED_JSON.as_bytes(),
                );
                return;
            };
            match redeem_res {
                // Forward gateway-verified `cred.challenge_id` (not unverified client `cred.tx_id`).
                Ok(()) => (gross_settled, cred.challenge_id, PaymentMode::FastTransfer),
                Err(why) => {
                    send_402(gw, conn, Some(why));
                    return;
                }
            }
        } else {
            send_402(gw, conn, None);
            return;
        };

    match forward_paid_request(
        proxy_cfg,
        method,
        full_target,
        &raw_headers,
        req_body,
        paid_bits,
        &payment_id,
        payment_mode,
    ) {
        Ok(upstream_resp) => {
            let status_line = format!("{} {}", upstream_resp.status_code, upstream_resp.reason);
            let mut merged_hdrs = String::from(base_hdrs);
            for (name, val) in &upstream_resp.extra_headers {
                if matches!(
                    name.to_ascii_lowercase().as_str(),
                    "access-control-allow-origin" | "cache-control" | "x-content-type-options"
                ) {
                    continue;
                }
                merged_hdrs.push_str(name);
                merged_hdrs.push_str(": ");
                merged_hdrs.push_str(val);
                merged_hdrs.push_str("\r\n");
            }
            metrics.record_http_status(&status_line);
            conn.respond(
                &status_line,
                &upstream_resp.content_type,
                &merged_hdrs,
                &upstream_resp.body,
            );
        }
        Err(err) => {
            log_event(
                "warn",
                "proxy.upstream_error",
                &[("path", path), ("error", &err.to_string())],
            );
            let json = format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&err.to_string())
            );
            metrics.record_http_status(err.http_status());
            conn.respond(
                err.http_status(),
                "application/json",
                base_hdrs,
                json.as_bytes(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::path::PathBuf;
    use std::thread;

    const TEST_SECRET: &str = "whsec_headless_gateway_regression_test_secret";

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "xcr_gw_headless_test_{tag}_{}_{}",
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
    ) -> (SocketAddr, SocketAddr, OperatorToken) {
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
        let tok_path = token_path_for_wallet(wallet, NetworkProfile::LocalDevnet);
        for _ in 0..2400 {
            if let Ok(token) = OperatorToken::read(&tok_path) {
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

    fn stop_test_gw(wallet_addr: SocketAddr, token: &OperatorToken, dir: PathBuf) {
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
            assert!(body.contains("wallet is locked"), "{body}");
            assert!(!body.contains(&"00".repeat(32)));
        }

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn public_pay_button_rejects_to_override_and_headless_serves_no_wallet_html() {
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

        // Headless gateway serves 404 on GET / even for an authenticated operator:
        let (root_code, _) =
            crate::operator::operator_request(owner, &token, "GET", "/", "", b"").unwrap();
        assert_eq!(root_code, 404);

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

        let mut gw = HeadlessGateway::open(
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

        let model_price = Amount::from_chips(50).unwrap();
        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                http402_prices: vec![("/v1/model".into(), model_price)],
                ..LiveGatewayOptions::default()
            },
        );

        let (bad_code, bad_body) = crate::http_request(
            public,
            "GET",
            "/api/402/challenge?resource=/v1/model&amount=0.01",
        )
        .unwrap();
        assert_eq!(bad_code, 400, "{bad_body}");

        let (ch_code, ch_body) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/model").unwrap();
        assert_eq!(ch_code, 402, "{ch_body}");
        assert!(
            ch_body.contains(&format!(r#""amount_bits":{}"#, model_price.bits())),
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
    fn callback_hosts_and_cookie_rpc_csrf_are_enforced() {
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
            "{b1}"
        );

        let (cf_bad, _, _) =
            raw_http_with_host(public, "POST", "/api/cover-fee", "0.0.0.0:8080", b"{}");
        assert_eq!(cf_bad, 400);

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

        let (rpc_no_csrf, _, _) = crate::http_exchange(
            owner,
            "POST",
            "/rpc",
            &format!("Cookie: {cookie_kv}\r\nContent-Type: application/json\r\n"),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
        )
        .unwrap();
        assert_eq!(rpc_no_csrf, 403);

        let (rpc_bearer, _, _) = crate::http_exchange(
            owner,
            "POST",
            "/rpc",
            &format!(
                "Authorization: Bearer {}\r\nContent-Type: application/json\r\n",
                token.as_str()
            ),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
        )
        .unwrap();
        assert_eq!(rpc_bearer, 200);

        stop_test_gw(owner, &token, dir);
    }

    const PROXY_DAEMON_ENV: &str = "XCR_TEST_HEADLESS_PAID_PROXY_DAEMON_DATADIR";

    struct ProxyDaemonGuard {
        child: Option<std::process::Child>,
        _stdout: Option<std::io::BufReader<std::process::ChildStdout>>,
        addr: SocketAddr,
    }

    impl Drop for ProxyDaemonGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = xcr_wallet::cli_shutdown_daemon(self.addr);
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn spawn_proxy_test_daemon(test_name: &str, data_dir: &Path) -> ProxyDaemonGuard {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env(PROXY_DAEMON_ENV, data_dir.as_os_str())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut guard = ProxyDaemonGuard {
            child: Some(child),
            _stdout: None,
            addr: "127.0.0.1:0".parse().unwrap(),
        };
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            assert!(
                reader.read_line(&mut line).unwrap() > 0,
                "node daemon exited before READY"
            );
            if let Some(rest) = line.trim().strip_prefix("READY bind=") {
                guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
                guard._stdout = Some(reader);
                return guard;
            }
        }
    }

    #[test]
    fn paid_reverse_proxy_end_to_end_402_fast_transfer_and_channel_voucher() {
        use std::collections::BTreeSet;
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xcr_http402::{ScopedAgentAccount, ScopedAgentPolicy, UpstreamTarget};
        use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
        use xcr_sdk::http_client::json_string_field;
        use xcr_sdk::{PayChanVoucher, ZeroizingSeed, sign_paychan_open};
        use xcr_wallet::{WalletFile, cli_init_wallet};

        if let Ok(dir) = std::env::var(PROXY_DAEMON_ENV) {
            xcr_node::run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
            return;
        }

        xcr_wallet::set_cli_network(NetworkProfile::LocalDevnet);
        let dir = temp_dir("paid_proxy_e2e");
        let node_dir = dir.join("node");
        xcr_sdk::owner_only::ensure_owner_only_dir(&node_dir).unwrap();
        let daemon = spawn_proxy_test_daemon(
            "headless_gateway::tests::paid_reverse_proxy_end_to_end_402_fast_transfer_and_channel_voucher",
            &node_dir,
        );
        let node = daemon.addr;

        // Start a loopback mock upstream API verifying header sanitization & payment injection.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);
        thread::spawn(move || {
            for stream in upstream_listener.incoming() {
                let Ok(mut s) = stream else { break };
                let hits = Arc::clone(&hits_clone);
                thread::spawn(move || {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 2048];
                    let (head_end, body_len) = loop {
                        let n = s.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_str = String::from_utf8_lossy(&raw[..pos]);
                            let cl = head_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            break (pos + 4, cl);
                        }
                    };
                    while raw.len() < head_end + body_len {
                        let n = s.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
                    let body =
                        String::from_utf8_lossy(&raw[head_end..head_end + body_len]).into_owned();
                    let req_line = head.lines().next().unwrap_or("");
                    let lower = head.to_ascii_lowercase();

                    // Client spoofing & credential headers MUST never reach the upstream backend:
                    assert!(
                        !lower.contains("authorization:"),
                        "leaked Authorization: {head}"
                    );
                    assert!(
                        !lower.contains("x-xcr-payment:"),
                        "leaked X-XCR-Payment: {head}"
                    );
                    assert!(
                        !lower.contains("x-credits-stream-voucher:"),
                        "leaked voucher header: {head}"
                    );
                    assert!(
                        !lower.contains("x-credits-spoof:"),
                        "leaked spoofed X-Credits-* header: {head}"
                    );
                    assert!(
                        !lower.contains("999999999"),
                        "spoofed X-Credits-Paid-Bits reached upstream: {head}"
                    );

                    let find_hdr = |want: &str| {
                        head.lines()
                            .skip(1)
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case(want)
                                    .then(|| v.trim().to_owned())
                            })
                            .unwrap_or_default()
                    };
                    let paid_bits = find_hdr("X-Credits-Paid-Bits");
                    let payment_id = find_hdr("X-Credits-Payment-Id");
                    let payment_mode = find_hdr("X-Credits-Payment-Mode");
                    hits.fetch_add(1, Ordering::SeqCst);

                    let resp_json = format!(
                        r#"{{"ok":true,"target":"{}","paid_bits":{},"payment_id":"{}","payment_mode":"{}","body_len":{}}}"#,
                        json_escape(req_line),
                        paid_bits,
                        json_escape(&payment_id),
                        json_escape(&payment_mode),
                        body.len(),
                    );
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Upstream-Backend: inference-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    let _ = s.write_all(wire.as_bytes());
                });
            }
        });

        // Fund merchant gateway wallet and buyer agent account on local devnet.
        let shop_wallet = dir.join("shop.wallet");
        let seller_raw_seed = xcr_sdk::new_master_seed();
        cli_init_wallet(&WalletFile::new(&shop_wallet), seller_raw_seed, node).unwrap();
        let seller_net_seed = xcr_sdk::network_seed(&seller_raw_seed, NetworkProfile::LocalDevnet);
        let seller_account = xcr_sdk::account_keypair(&seller_net_seed).address();

        let buyer_seed = [0xB7; 32];
        let buyer_kp = xcr_sdk::account_keypair(&buyer_seed);
        let buyer_addr = buyer_kp.address();
        let grant = Amount::from_credits(20).unwrap();
        let limit = xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;
        let (_, buyer_pk, reg_sig) = xcr_sdk::sign_account_registration(
            &NetworkProfile::LocalDevnet.chain_domain(),
            &buyer_seed,
            limit,
            grant,
        );
        rpc_call(
            node,
            &NodeRpcRequest::RegisterAccount {
                address: buyer_addr,
                public_key: buyer_pk,
                grant_from_miner: grant,
                daily_limit: limit,
                signature: reg_sig,
            },
            Duration::from_secs(8),
        )
        .unwrap();

        let mut buyer_agent = ScopedAgentAccount::new(
            Some(ZeroizingSeed::new(buyer_seed)),
            ScopedAgentPolicy {
                max_per_call: Amount::from_credits(5).unwrap(),
                max_per_day: Amount::from_credits(20).unwrap(),
                confirm_above: Amount::from_credits(5).unwrap(),
                allowed_recipients: BTreeSet::new(),
                paused: false,
                ..ScopedAgentPolicy::default()
            },
            NetworkProfile::LocalDevnet,
            node,
        );

        let default_price = Amount::from_chips(2).unwrap(); // 20,000 bits
        let chat_price = Amount::from_chips(5).unwrap(); // 50,000 bits
        let proxy_cfg = PaidProxyConfig::new(
            UpstreamTarget::parse(&format!("http://{upstream_addr}/backend")).unwrap(),
            default_price,
        )
        .with_mount_prefix("/proxy")
        .with_route_price("/v1/chat", chat_price);

        let public_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let owner_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let public = public_listener.local_addr().unwrap();
        let owner = owner_listener.local_addr().unwrap();
        let shop_clone = shop_wallet.clone();
        thread::spawn(move || {
            let _ = serve_live_wallet_gateway_with_options(
                GatewayListeners::both(public_listener, owner_listener),
                &shop_clone,
                node,
                "devnet".into(),
                NetworkProfile::LocalDevnet,
                LiveGatewayOptions {
                    paid_proxy: Some(proxy_cfg),
                    ..LiveGatewayOptions::default()
                },
            );
        });
        let tok_path = token_path_for_wallet(&shop_wallet, NetworkProfile::LocalDevnet);
        let token = (0..2400)
            .find_map(|_| {
                OperatorToken::read(&tok_path).ok().or_else(|| {
                    thread::sleep(Duration::from_millis(25));
                    None
                })
            })
            .expect("gateway operator token");

        // 1. Unpaid POST /proxy/v1/chat -> 402 Payment Required with valid Http402Challenge:
        let chat_payload = br#"{"model":"credits-1","messages":[{"role":"user","content":"hi"}]}"#;
        let (c402, hdrs402, body402) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            "Content-Type: application/json\r\n",
            chat_payload,
        )
        .unwrap();
        assert_eq!(c402, 402, "{body402}");
        let www_auth = hdrs402
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("www-authenticate")
                    .then(|| v.trim().to_owned())
            })
            .expect("WWW-Authenticate header on 402 response");
        let ch = Http402Challenge::parse_header(&www_auth).expect("valid XCR-402 challenge");
        assert_eq!(ch.amount, chat_price);
        assert_eq!(ch.resource, "/proxy/v1/chat");
        assert_eq!(
            xcr_http_kit::extract_json_u128(&body402, "price_bits"),
            Some(chat_price.bits())
        );
        assert_eq!(
            json_string_field(&body402, "resource").as_deref(),
            Some("/proxy/v1/chat")
        );
        assert_eq!(
            json_string_field(&body402, "pay_to").as_deref(),
            Some(ch.recipient.as_str())
        );
        assert_eq!(
            json_string_field(&body402, "challenge").as_deref(),
            Some(www_auth.as_str())
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // Path traversal attempt is rejected with 400 Bad Request:
        let (trav_code, _, _) =
            crate::http_exchange(public, "GET", "/proxy/../secret", "", b"").unwrap();
        assert_eq!(trav_code, 400);

        // 2. Underpaid credential (unsettled / below required route price) -> rejected (402):
        let underpaid_cred = Http402Credential {
            challenge_id: ch.challenge_id.clone(),
            tx_id: "11".repeat(32),
            paid_bits: default_price.bits(), // 20,000 < 50,000 required!
            resource: "/proxy/v1/chat".to_owned(),
            expires_unix: ch.expires_unix,
            mac_hex: ch.mac_hex.clone(),
        };
        let (under_code, _, under_body) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            &format!(
                "Authorization: {}\r\nContent-Type: application/json\r\n",
                underpaid_cred.to_authorization_header()
            ),
            chat_payload,
        )
        .unwrap();
        assert_eq!(under_code, 402, "{under_body}");

        // Claiming full 50,000 bits in the header without having settled on the node -> rejected (402):
        let unpaid_cred = Http402Credential {
            paid_bits: chat_price.bits(),
            ..underpaid_cred
        };
        let (unsettled_code, _, unsettled_body) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            &format!(
                "Authorization: {}\r\nContent-Type: application/json\r\n",
                unpaid_cred.to_authorization_header()
            ),
            chat_payload,
        )
        .unwrap();
        assert_eq!(unsettled_code, 402, "{unsettled_body}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // Wait for STEALTH_SWEEP_DEBOUNCE after the unpaid probe so the legitimate paid sweep runs.
        thread::sleep(crate::headless_session::STEALTH_SWEEP_DEBOUNCE + Duration::from_millis(50));
        // 3. Pay challenge over 1-RTT transfer and verify spoofed X-Credits-* headers are stripped:
        let now = now_secs();
        let valid_cred = buyer_agent
            .pay_challenge(&ch, now)
            .expect("1-RTT agent 402 payment");
        let spoofed_hdrs = format!(
            "Authorization: {}\r\nX-Credits-Paid-Bits: 999999999\r\nX-Credits-Payment-Id: forged\r\nX-Credits-Payment-Mode: forged\r\nX-Credits-Spoof: evil\r\nContent-Type: application/json\r\n",
            valid_cred.to_authorization_header()
        );
        let (paid_code, paid_hdrs, paid_body) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            &spoofed_hdrs,
            chat_payload,
        )
        .unwrap();
        assert_eq!(paid_code, 200, "{paid_body}");
        assert!(
            paid_hdrs
                .to_ascii_lowercase()
                .contains("x-upstream-backend: inference-1"),
            "{paid_hdrs}"
        );
        assert_eq!(
            xcr_http_kit::extract_json_u128(&paid_body, "paid_bits"),
            Some(chat_price.bits()),
            "{paid_body}"
        );
        assert_eq!(
            json_string_field(&paid_body, "payment_id").as_deref(),
            Some(valid_cred.challenge_id.as_str())
        );
        assert_eq!(
            json_string_field(&paid_body, "payment_mode").as_deref(),
            Some("fast-transfer")
        );
        assert!(
            paid_body.contains("POST /backend/v1/chat HTTP/1.1"),
            "{paid_body}"
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 4. Replaying the redeemed credential -> rejected (402) and upstream is NOT invoked:
        let (replay_code, _, replay_body) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            &spoofed_hdrs,
            chat_payload,
        )
        .unwrap();
        assert_eq!(replay_code, 402, "{replay_body}");
        assert!(replay_body.contains("replay"), "{replay_body}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 5. Funded payment-channel voucher (`X-Credits-Stream-Voucher`) deduction & settlement:
        let deposit = Amount::from_chips(20).unwrap();
        let fee = ScopedAgentAccount::stream_open_fee();
        let expiry = now + 3_600;
        let salt = [0x42; 16];
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let (payer, payer_pubkey, channel_id, open_sig) = sign_paychan_open(
            &chain,
            &buyer_seed,
            &seller_account,
            deposit,
            fee,
            expiry,
            salt,
        );
        match rpc_call(
            node,
            &NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee: seller_account,
                deposit,
                fee,
                expiry_unix: expiry,
                salt,
                signature_bytes: open_sig,
            },
            Duration::from_secs(8),
        )
        .unwrap()
        {
            NodeRpcResponse::ContractReceipt { accepted: true, .. } => {}
            other => panic!("expected OpenPayChannel accepted, got {other:?}"),
        }

        // Underpaid voucher (10,000 bits < 20,000 default_price on /proxy/health) -> 402:
        let v_under =
            PayChanVoucher::sign_tick(&chain, &buyer_seed, channel_id, Amount::from_bits(10_000))
                .to_uri();
        let (vu_code, _, _) = crate::http_exchange(
            public,
            "GET",
            "/proxy/health",
            &format!("{HEADER_STREAM_VOUCHER}: {v_under}\r\n"),
            b"",
        )
        .unwrap();
        assert_eq!(vu_code, 402);

        // Valid voucher 1 (20,000 bits) on GET /proxy/health -> 200 OK:
        let v1 = PayChanVoucher::sign_tick(&chain, &buyer_seed, channel_id, default_price).to_uri();
        let (v1_code, _, v1_body) = crate::http_exchange(
            public,
            "GET",
            "/proxy/health",
            &format!("{HEADER_STREAM_VOUCHER}: {v1}\r\nX-Credits-Paid-Bits: 999999999\r\n"),
            b"",
        )
        .unwrap();
        assert_eq!(v1_code, 200, "{v1_body}");
        assert_eq!(
            xcr_http_kit::extract_json_u128(&v1_body, "paid_bits"),
            Some(default_price.bits())
        );
        assert_eq!(
            json_string_field(&v1_body, "payment_id").as_deref(),
            Some(channel_id.to_hex().as_str())
        );
        assert_eq!(
            json_string_field(&v1_body, "payment_mode").as_deref(),
            Some("payment-channel")
        );

        // Replaying voucher 1 -> 402:
        let (v1_replay, _, _) = crate::http_exchange(
            public,
            "GET",
            "/proxy/health",
            &format!("{HEADER_STREAM_VOUCHER}: {v1}\r\n"),
            b"",
        )
        .unwrap();
        assert_eq!(v1_replay, 402);

        // Monotonic voucher 2 (+50,000 bits = 70,000 cumulative) on POST /proxy/v1/chat -> 200 OK:
        let v2_total = default_price.saturating_add(chat_price);
        let v2 = PayChanVoucher::sign_tick(&chain, &buyer_seed, channel_id, v2_total).to_uri();
        let (v2_code, _, v2_body) = crate::http_exchange(
            public,
            "POST",
            "/proxy/v1/chat",
            &format!("{HEADER_STREAM_VOUCHER}: {v2}\r\nContent-Type: application/json\r\n"),
            chat_payload,
        )
        .unwrap();
        assert_eq!(v2_code, 200, "{v2_body}");
        assert_eq!(
            xcr_http_kit::extract_json_u128(&v2_body, "paid_bits"),
            Some(chat_price.bits())
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

        // Shutting down flushes and settles the highest channel voucher (70,000 bits) on the node:
        stop_test_gw(owner, &token, dir);
        match rpc_call(
            node,
            &NodeRpcRequest::GetPayChannels,
            Duration::from_secs(8),
        )
        .unwrap()
        {
            NodeRpcResponse::PayChannelList { channels } => {
                let (_, _, _, _, left, _, closed, settled) = channels
                    .into_iter()
                    .find(|c| c.0 == channel_id)
                    .expect("settled channel");
                assert!(!closed);
                assert_eq!(settled, v2_total);
                assert_eq!(left, deposit.checked_sub(v2_total).unwrap());
            }
            other => panic!("unexpected GetPayChannels response: {other:?}"),
        }
    }

    #[test]
    fn wallet_lock_scrubs_keys_and_fails_closed_on_mcp_and_402_and_unlock_rejects_query_pw() {
        let dir = temp_dir("c2_lock_fail_closed");
        let wallet = dir.join("merchant.wallet");
        let sealed = xcr_sdk::encrypt_wallet_seed(&[0x6A; 32], "secret-pass-42", [9u8; 16], 1)
            .expect("seal wallet");
        xcr_sdk::owner_only::write_owner_only_file(&wallet, &sealed).unwrap();

        let opts = LiveGatewayOptions {
            initial_password: Some("secret-pass-42".into()),
            webhook_secret: TEST_SECRET.into(),
            ..LiveGatewayOptions::default()
        };
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("secret-pass-42"), "{dbg}");
        assert!(!dbg.contains(TEST_SECRET), "{dbg}");

        let (public, owner, token) = start_test_gw(&wallet, opts);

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

        // Lock the wallet via POST /api/wallet/lock.
        let (lock_code, lock_body) =
            crate::operator::operator_request(owner, &token, "POST", "/api/wallet/lock", "", b"")
                .unwrap();
        assert_eq!(lock_code, 200, "{lock_body}");

        // Both /mcp and /api/402/challenge MUST fail closed with 503 after lock!
        let (c_post, c_post_body) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/test").unwrap();
        assert_eq!(c_post, 503, "{c_post_body}");
        assert!(c_post_body.contains("wallet is locked"), "{c_post_body}");

        let (mcp_post, mcp_post_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/mcp",
            "Content-Type: application/json\r\n",
            br#"{"jsonrpc":"2.0","id":2,"method":"initialize"}"#,
        )
        .unwrap();
        assert_eq!(mcp_post, 503, "{mcp_post_body}");
        assert!(
            mcp_post_body.contains("wallet is locked"),
            "{mcp_post_body}"
        );

        // Unlock password in URL query string MUST be rejected (400 Bad Request).
        let (q_code, q_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/api/wallet/unlock?password=secret-pass-42",
            "",
            b"",
        )
        .unwrap();
        assert_eq!(q_code, 400, "{q_body}");

        // Invalid decision on /api/agent/approve MUST return 400 Bad Request.
        let (apv_code, apv_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/api/agent/approve?id=apv_1&decision=maybe",
            "",
            b"",
        )
        .unwrap();
        assert_eq!(apv_code, 400, "{apv_body}");

        // Unlock via POST JSON body restores /mcp and /api/402/challenge.
        let (u_code, u_body) = crate::operator::operator_request(
            owner,
            &token,
            "POST",
            "/api/wallet/unlock",
            "Content-Type: application/json\r\n",
            br#"{"password":"secret-pass-42"}"#,
        )
        .unwrap();
        assert_eq!(u_code, 200, "{u_body}");
        let (c_re, _) =
            crate::http_request(public, "GET", "/api/402/challenge?resource=/v1/test").unwrap();
        assert_eq!(c_re, 402);

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn non_proxy_headless_gateway_accepts_slh_dsa_256s_body_and_rejects_over_256_kib() {
        assert_eq!(MAX_GATEWAY_REQUEST_BYTES, 256 * 1024);
        let dir = temp_dir("slh_dsa_256s_non_proxy_body_cap");
        let wallet = dir.join("merchant.wallet");
        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                ..LiveGatewayOptions::default()
            },
        );

        // ~128 KiB POST /api/relay payload must pass HTTP intake (handled by relay desk, NOT 413).
        let medium_body = " ".repeat(128 * 1024);
        let (med_code, _, med_resp) = crate::http_exchange(
            public,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            medium_body.as_bytes(),
        )
        .unwrap();
        assert_ne!(
            med_code, 413,
            "128 KiB body must not be rejected as 413 on non-proxy gateway: {med_resp}"
        );
        assert_eq!(med_code, 400, "{med_resp}");
        assert!(med_resp.contains("nothing to pass on"), "{med_resp}");

        // > 256 KiB POST /api/relay payload must be rejected with 413 Payload Too Large.
        let oversized_body = vec![b'a'; MAX_GATEWAY_REQUEST_BYTES + 1];
        let (over_code, _, over_resp) = crate::http_exchange(
            public,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            &oversized_body,
        )
        .unwrap();
        assert_eq!(over_code, 413, "{over_resp}");

        stop_test_gw(owner, &token, dir);
    }

    #[test]
    fn healthz_metrics_and_graceful_shutdown_signal_work_cleanly() {
        let dir = temp_dir("healthz_metrics_signal");
        let wallet = dir.join("merchant.wallet");
        let public = TcpListener::bind("127.0.0.1:0").unwrap();
        let owner = TcpListener::bind("127.0.0.1:0").unwrap();
        let public_addr = public.local_addr().unwrap();
        let wallet_addr = owner.local_addr().unwrap();
        let no_node = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let stop = ShutdownSignal::new();
        let srv_stop = stop.clone();
        let w = wallet.clone();
        let handle = thread::spawn(move || {
            serve_live_wallet_gateway_with_shutdown(
                GatewayListeners::both(public, owner),
                &w,
                no_node,
                "devnet".into(),
                NetworkProfile::LocalDevnet,
                LiveGatewayOptions {
                    webhook_secret: TEST_SECRET.into(),
                    enable_public_metrics: false,
                    ..LiveGatewayOptions::default()
                },
                srv_stop,
            )
        });
        let tok_path = token_path_for_wallet(&wallet, NetworkProfile::LocalDevnet);
        let token = (0..2400)
            .find_map(|_| {
                OperatorToken::read(&tok_path).ok().or_else(|| {
                    thread::sleep(Duration::from_millis(25));
                    None
                })
            })
            .expect("operator token");

        // Unauthenticated GET /healthz succeeds on both public and admin listeners.
        let (h_pub_code, h_pub_body) = crate::http_request(public_addr, "GET", "/healthz").unwrap();
        assert_eq!(h_pub_code, 200, "{h_pub_body}");
        assert_eq!(
            h_pub_body,
            r#"{"ok":true,"mode":"headless","wallet_locked":false}"#
        );
        let (h_adm_code, h_adm_body) = crate::http_request(wallet_addr, "GET", "/healthz").unwrap();
        assert_eq!(h_adm_code, 200, "{h_adm_body}");
        assert!(h_adm_body.contains(r#""ok":true"#), "{h_adm_body}");

        // Public GET /metrics is 404 by default; authenticated admin GET /metrics returns 200 Prometheus text.
        let (m_pub_code, _) = crate::http_request(public_addr, "GET", "/metrics").unwrap();
        assert_eq!(m_pub_code, 404);
        let (m_adm_code, m_adm_body) =
            crate::operator::operator_request(wallet_addr, &token, "GET", "/metrics", "", b"")
                .unwrap();
        assert_eq!(m_adm_code, 200, "{m_adm_body}");
        assert!(
            m_adm_body.contains(r#"xcr_gateway_healthz_checks_total{mode="headless"} 2"#),
            "{m_adm_body}"
        );

        // Trigger cooperative OS shutdown signal and confirm clean thread exit.
        stop.trigger();
        let res = handle.join().unwrap();
        assert!(res.is_ok(), "{res:?}");

        // Also verify public GET /metrics when explicitly opted in.
        let public2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let public2_addr = public2.local_addr().unwrap();
        let stop2 = ShutdownSignal::new();
        let srv_stop2 = stop2.clone();
        let w2 = wallet.clone();
        let handle2 = thread::spawn(move || {
            serve_live_wallet_gateway_with_shutdown(
                GatewayListeners::public_only(public2),
                &w2,
                no_node,
                "devnet".into(),
                NetworkProfile::LocalDevnet,
                LiveGatewayOptions {
                    webhook_secret: TEST_SECRET.into(),
                    enable_public_metrics: true,
                    ..LiveGatewayOptions::default()
                },
                srv_stop2,
            )
        });
        let (mp_code, mp_hdrs, mp_body) =
            crate::http_exchange(public2_addr, "GET", "/metrics", "", b"").unwrap();
        assert_eq!(mp_code, 200, "{mp_body}");
        assert!(mp_hdrs.contains("text/plain; version=0.0.4"), "{mp_hdrs}");
        assert!(
            mp_body.contains(r#"xcr_gateway_requests_total{mode="headless"}"#),
            "{mp_body}"
        );
        stop2.trigger();
        assert!(handle2.join().unwrap().is_ok());

        let _ = std::fs::remove_dir_all(dir);
    }
}
