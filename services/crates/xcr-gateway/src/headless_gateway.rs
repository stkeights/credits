// SPDX-License-Identifier: Apache-2.0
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
    GatewayListeners, Incoming, Intake, Surface, check_csrf_request_allowed, generate_csrf_token,
    is_http_1_1, json_escape, percent_decode, query_param,
};
use xcr_http402::micropass::EMBED_MICROPASS_JS;
use xcr_http402::{
    Http402Credential, StreamResource, agent_overview_json, handle_mcp_jsonrpc_opt_gate,
    policy_from_query, serve_stream,
};
use xcr_merchant_pos::outbox::WebhookOutbox;
use xcr_merchant_pos::{
    EMBED_CHECKOUT_JS, ReceiptDesk, check_webhook_secret, check_webhook_url,
    sponsor_covered_payment,
};
use xcr_sdk::{PaymentRequestUri, QrCode, format_pay_button_json, format_well_known_pay_json};
use xcr_tx_broadcaster::{RelayDesk, handle as handle_relay, spawn_retry_thread};
use xcr_types::{Amount, Hash32};

use crate::headless_session::{
    HeadlessGateway, body_string_param, parse_amount_or_chips, request_host,
};

const WALLET_LOCKED_JSON: &str = r#"{"accepted":false,"ok":false,"error":"wallet is locked"}"#;

/// Options for [`serve_headless_gateway`] / [`serve_live_wallet_gateway_with_options`].
#[derive(Clone, Debug, Default)]
pub struct LiveGatewayOptions {
    pub initial_password: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_secret: String,
    pub stream_resources: Vec<StreamResource>,
    pub http402_prices: Vec<(String, Amount)>,
    pub operator_token: Option<OperatorToken>,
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
    serve_live_wallet_gateway_with_options(
        listeners,
        wallet_path,
        node_addr,
        network_label,
        network,
        options,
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
    let LiveGatewayOptions {
        initial_password,
        webhook_url,
        webhook_secret,
        stream_resources,
        http402_prices,
        operator_token,
    } = options;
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
    if let Some(gate) = gw.http402_gate.as_mut() {
        for (res, amt) in &gw.http402_prices {
            gate.set_resource_price(res.clone(), *amt);
        }
    }

    let csrf_token = generate_csrf_token();
    let relay_desk = Arc::new(Mutex::new(RelayDesk::new(
        node_addr,
        Some(xcr_wallet::sidecar_path_for_network(
            wallet_path,
            network,
            "relay-queue",
        )),
    )));
    spawn_retry_thread(Arc::clone(&relay_desk));

    gw.record_stream_income();
    let wallet_addr = listeners.wallet_addr();
    let intake = Intake::start_gateway(listeners, 32_768)?;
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

    loop {
        let Incoming {
            request: req_text,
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

        let kind = match http_guard::admit(surface, method, path, &req_text, peer_addr.ip()) {
            Ok(kind) => kind,
            Err((status, why)) => {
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
            continue;
        };
        let mut extra_hdrs = Cow::Borrowed(http_guard::response_headers(surface, kind));

        if path.starts_with("/api/relay") {
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            if let Some((status, json)) = handle_relay(&relay_desk, method, path, query, body) {
                conn.respond(status, "application/json", &extra_hdrs, json.as_bytes());
                continue;
            }
        }

        if method == "POST"
            && kind == Endpoint::Wallet
            && !operator_bearer
            && !check_csrf_request_allowed(&req_text, &csrf_token)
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
                            Hash32(account_addr.0).to_hex()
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
                                xcr_sdk::checkout::with_fee_cover(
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
                            Surface::Public => Hash32(account_addr.0).to_hex(),
                            Surface::Wallet => query_param(query, "to")
                                .map(percent_decode)
                                .unwrap_or_else(|| Hash32(account_addr.0).to_hex()),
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
                gw.unlocked_seed = None;
                (
                    "200 OK",
                    "application/json",
                    Cow::Borrowed(r#"{"locked":true}"#),
                )
            }
            ("POST", "/api/wallet/unlock") => {
                let raw_body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let pw = query_param(query, "password")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "password"))
                    .unwrap_or_default();
                let cur_pw = query_param(query, "current_password")
                    .map(percent_decode)
                    .or_else(|| body_string_param(raw_body, "current_password"));
                let (st, json) =
                    gw.handle_unlock_or_encrypt(peer_addr.ip(), &pw, cur_pw.as_deref());
                (st, "application/json", Cow::Owned(json))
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
                let approve = query_param(query, "decision") == Some("approve");
                let done = gw.agent_account.answer_approval(id, approve, now);
                (
                    "200 OK",
                    "application/json",
                    Cow::Owned(format!(r#"{{"answered":{done}}}"#)),
                )
            }
            ("POST", "/mcp") => {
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
                    let default_chips = 10u64;
                    let price = if has_caller_price {
                        parse_amount_or_chips(query, 0)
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
                    let min_price = parse_amount_or_chips(query, 1);
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match Http402Credential::parse_header(auth) {
                        Some(cred) => {
                            let mac_check = gw
                                .http402_gate
                                .as_ref()
                                .unwrap()
                                .check_credential_mac(&cred, &resource, min_price, now);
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
                                    match gw.http402_gate.as_mut().unwrap().verify_and_redeem(
                                        &cred,
                                        &resource,
                                        min_price,
                                        gross_settled,
                                        now,
                                    ) {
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
                            let body = req_text
                                .split_once("\r\n\r\n")
                                .map_or("", |(_, b)| b)
                                .as_bytes()
                                .to_vec();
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
        std::fs::create_dir_all(&d).unwrap();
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
        std::fs::write(&wallet, sealed).unwrap();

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
        std::fs::write(&wallet, plain).unwrap();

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
        std::fs::write(&wallet, plain).unwrap();

        let unit_wallet = dir.join("unit.wallet");
        let mut plain_unit = xcr_sdk::PLAIN_WALLET_MAGIC.to_vec();
        plain_unit.extend_from_slice(&[0x5D; 32]);
        std::fs::write(&unit_wallet, plain_unit).unwrap();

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

        let (public, owner, token) = start_test_gw(
            &wallet,
            LiveGatewayOptions {
                webhook_secret: TEST_SECRET.into(),
                http402_prices: vec![("/v1/model".into(), Amount::from_bits(500_000))],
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
        assert!(ch_body.contains(r#""amount_bits":500000"#), "{ch_body}");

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
        std::fs::write(&wallet, plain).unwrap();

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
}
