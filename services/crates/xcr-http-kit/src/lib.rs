// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Zero-dependency HTTP/1.1 framing, dual-surface listeners, origin/CSRF/DNS-rebinding guards,
//! operator authentication, URL query decoding, JSON helpers, and JSON-RPC 2.0 handling.

#![forbid(unsafe_code)]

pub mod http1_framing;
pub mod http_guard;
pub mod json;
pub mod jsonrpc;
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
pub use server::{Conn, GatewayListeners, Incoming, Intake, IntakeLimits, Surface};
pub use unlock_limiter::UnlockRateLimiter;
pub use url_query::{percent_decode, query_param};
