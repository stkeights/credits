// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Zero-dependency HTTP/1.1 framing, dual-surface listeners, origin/CSRF/DNS-rebinding guards,
//! operator authentication, URL query decoding, JSON helpers, JSON-RPC 2.0 handling, and
//! Prometheus / structured JSON observability.
//!
//! # Examples
//!
//! Parse URL query parameters, escape strings for JSON, and classify public vs operator routes:
//!
//! ```
//! use xcr_http_kit::http_guard::{Endpoint, endpoint};
//! use xcr_http_kit::{json_escape, percent_decode, query_param};
//!
//! let inv = query_param("inv=ORD%2D1042&memo=Tea+Box", "inv").map(percent_decode);
//! assert_eq!(inv.as_deref(), Some("ORD-1042"));
//! assert_eq!(json_escape("ok\n\"1\""), r#"ok\n\"1\""#);
//! assert_eq!(endpoint("GET", "/healthz"), Endpoint::Shop { cors: false });
//! assert_eq!(endpoint("GET", "/api/state"), Endpoint::Wallet);
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod http1_framing;
pub mod http_guard;
pub mod json;
pub mod jsonrpc;
pub mod observability;
pub mod operator;
pub mod server;
pub mod unlock_limiter;
pub mod url_query;

pub use http1_framing::{
    ChunkedResponse, HEADER_DEADLINE, HttpReadOutcome, HttpResponseStream, MAX_HEAD_BYTES,
    MAX_HEADER_LINE_BYTES, MAX_HEADER_LINES, REQUEST_DEADLINE, WRITE_DEADLINE,
    check_csrf_request_allowed, generate_csrf_token, http_exchange, http_request,
    http_request_with_token, http_response_bytes, is_http_1_1, parse_http_url,
    read_http_request_within, write_all_within, write_http_response,
};
pub use json::{
    extract_json_id, extract_json_str, extract_json_u64, extract_json_u128, is_valid_json,
    is_valid_json_object, json_escape,
};
pub use observability::{
    GatewayMetrics, PROMETHEUS_CONTENT_TYPE, format_log_line, healthz_json, log_event,
    log_format_is_json, metrics_env_enabled,
};
pub use server::{Conn, GatewayListeners, Incoming, Intake, IntakeLimits, ShutdownSignal, Surface};
pub use unlock_limiter::UnlockRateLimiter;
pub use url_query::{percent_decode, query_param};
