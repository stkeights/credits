// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Headless **HTTP/JSON-RPC Merchant POS, HTTP 402, Metered Streams, MCP Agent Allowance, and
//! Offline Payment Relay Gateway** (`xcr-gateway`).
//!
//! Workspace architecture:
//! - [`xcr_http_kit`]: zero-dependency HTTP/1.1 framing, dual-surface socket isolation, CSRF/DNS-rebinding guards, operator auth, JSON-RPC 2.0
//! - [`xcr_tx_broadcaster`]: keyless store-and-forward transaction relay desk (`--relay`)
//! - [`xcr_merchant_pos`]: HMAC-SHA256 webhooks, 3-day retry outbox, signed checkout intents, checkout index, receipts, refunds, proof-of-reserves
//! - [`xcr_http402`]: `HTTP 402 Payment Required` challenges, metered payment-channel streaming, MCP AI-agent spending guardrails, `<xcr-micropass>`
//! - [`headless_gateway`]: headless merchant/402/stream/MCP/relay HTTP server
//!
//! Loopback browser wallet UI lives in `xcr-web-wallet`; public network status & snapshotter live
//! in `xcr-explorer`; EVM SHA-256 atomic swaps live in `xcr-evm-swaps`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod headless_gateway;
pub mod headless_session;

pub use headless_gateway as live_wallet;
pub use headless_gateway::{
    HeadlessGatewayOptions, LiveGatewayOptions, serve_headless_gateway,
    serve_headless_gateway_with_shutdown, serve_live_wallet_gateway,
    serve_live_wallet_gateway_full, serve_live_wallet_gateway_with_options,
    serve_live_wallet_gateway_with_password, serve_live_wallet_gateway_with_shutdown,
};
pub use xcr_http_kit::{
    GatewayListeners, GatewayMetrics, HttpResponseStream, PROMETHEUS_CONTENT_TYPE, ShutdownSignal,
    check_csrf_request_allowed, generate_csrf_token, healthz_json, http_exchange, http_guard,
    http_request, http_request_with_token, json_escape, jsonrpc, log_event, metrics_env_enabled,
    observability, operator, percent_decode, query_param, server, write_http_response,
};
pub use xcr_http402::micropass;
pub use xcr_http402::reverse_proxy::{
    self, DEFAULT_MAX_PROXY_RESPONSE_BYTES, DEFAULT_PROXY_MOUNT_PREFIX, DEFAULT_PROXY_PRICE_BITS,
    DEFAULT_PROXY_TIMEOUT, HEADER_PAID_BITS, HEADER_PAYMENT_ID, HEADER_PAYMENT_MODE,
    HEADER_STREAM_VOUCHER, PaidProxyConfig, PaymentMode, ProxiedHttpResponse, ProxyError,
    UpstreamTarget, forward_paid_request,
};
pub use xcr_merchant_pos::{hmac, merchant};
pub use xcr_tx_broadcaster::tx_broadcaster;
pub use xcr_tx_broadcaster::tx_broadcaster as relay;

/// Re-exported `HTTP 402` challenge, `MCP` JSON-RPC server, and scoped AI-agent allowance types.
pub mod agent_pay {
    pub use xcr_http402::agent_allowance::{
        AGENT_CHANNEL_EXTRA_SECS, APPROVAL_TTL_SECS, AgentStreamChannel, ApprovalState,
        MAX_AGENT_STREAM_CHANNELS, MAX_PENDING_APPROVALS, PendingApproval, ScopedAgentAccount,
        ScopedAgentPolicy, agent_overview_json, policy_from_query,
    };
    pub use xcr_http402::http402_auth::{
        DEFAULT_402_TTL_SECS, Http402Challenge, Http402Credential, Http402Gate,
    };
    pub use xcr_http402::mcp_jsonrpc::{
        handle_mcp_jsonrpc, handle_mcp_jsonrpc_opt_gate, handle_mcp_jsonrpc_with_streams,
    };
}

/// Re-exported metered payment-channel streaming server, voucher accounting, and stream client.
pub mod agent_stream {
    pub use xcr_http402::channel_accounting::{
        ChannelState, SETTLE_MARGIN_SECS, STREAM_CHALLENGE_TTL_SECS, STREAM_SCHEME,
        StreamChallenge, StreamIncome, StreamOpenRequest, StreamResource, StreamTerms,
        VoucherError,
    };
    pub use xcr_http402::stream_client as client;
    pub use xcr_http402::stream_persistence as persistence;
    pub use xcr_http402::stream_server::{
        Allowance, MAX_PENDING_SETTLEMENTS, MAX_STREAM_SESSIONS, StreamHub, now_unix, serve_stream,
    };
    pub use xcr_http402::unit_framer::{MAX_UNIT_BYTES, StreamUnit, UnitFramer};
}

/// Re-exported merchant webhook verification, 3-day retry outbox, checkout intents, and pay widget.
pub mod webhook {
    pub use xcr_merchant_pos::checkout_intent::{
        CheckoutIntent, MAX_CHECKOUT_INTENT_SECS, sign_checkout_intent,
    };
    pub use xcr_merchant_pos::hmac_webhook::{
        DEFAULT_PROCESSED_KEEP_SECS, DEFAULT_WEBHOOK_TOLERANCE_SECS, DeliveryError,
        MIN_WEBHOOK_SECRET_LEN, PaymentEvent, ProcessedWebhooks, RETIRED_DEFAULT_WEBHOOK_SECRET,
        VerifiedWebhook, WEBHOOK_SIGNATURE_HEADER, WebhookSignatureError, check_webhook_secret,
        check_webhook_url, generate_webhook_secret, new_event_id, payment_event_json,
        send_signed_webhook, verify_webhook, verify_webhook_signature, webhook_event_id,
        webhook_signature,
    };
    pub use xcr_merchant_pos::outbox;
    pub use xcr_merchant_pos::pay_widget::{
        EMBED_CHECKOUT_JS, public_pay_button_json, render_qr_svg,
    };
}
