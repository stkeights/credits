// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Loopback-only **Browser Wallet UI, `<xcr-micropass>` Visitor Wallet, and Standalone Practice
//! Chain** (`xcr-web-wallet`), built atop `xcr-http-kit`, `xcr-merchant-pos`, `xcr-http402`, and
//! `xcr-tx-broadcaster`.

#![forbid(unsafe_code)]

pub mod live_wallet;
mod standalone;
pub mod ui;

pub use standalone::{serve_gateway, serve_gateway_with_token};
pub use xcr_http_kit::http1_framing as http;
pub use xcr_http_kit::{
    GatewayListeners, HttpResponseStream, check_csrf_request_allowed, generate_csrf_token,
    http_exchange, http_guard, http_request, http_request_with_token, json_escape, jsonrpc,
    operator, percent_decode, query_param, server, write_http_response,
};
pub use xcr_http402::micropass;
pub use xcr_merchant_pos::{hmac, merchant};
pub use xcr_tx_broadcaster::tx_broadcaster as relay;

/// `GET /api/backup` used to answer with the recovery words; now it only says how to ask.
pub(crate) const BACKUP_NEEDS_POST: &str = r#"{"error":"Recovery words are shown only to the wallet page, with POST /api/backup (and the wallet password, if it has one)."}"#;

/// Re-exported `HTTP 402` challenge, `MCP` JSON-RPC server, and scoped AI-agent allowance types.
pub mod agent_pay {
    #[allow(deprecated)]
    pub use xcr_http402::agent_allowance::{
        AGENT_CHANNEL_EXTRA_SECS, APPROVAL_TTL_SECS, AgentStreamChannel, ApprovalState,
        MAX_AGENT_STREAM_CHANNELS, MAX_PENDING_APPROVALS, PendingApproval, ScopedAgentAccount,
        ScopedAgentPocket, ScopedAgentPolicy, agent_overview_json, policy_from_query,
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
