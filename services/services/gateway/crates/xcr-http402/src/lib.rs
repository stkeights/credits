// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Native `HTTP 402 Payment Required`, Model Context Protocol (`MCP`) scoped AI-agent spending
//! guardrails, metered payment-channel streaming, and `<xcr-micropass>` capability.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod agent_allowance;
pub mod channel_accounting;
pub mod http402_auth;
pub mod mcp_jsonrpc;
pub mod micropass;
pub mod reverse_proxy;
pub mod stream_client;
pub mod stream_persistence;
pub mod stream_server;
pub mod unit_framer;

pub use agent_allowance::{
    AGENT_CHANNEL_EXTRA_SECS, APPROVAL_TTL_SECS, AgentStreamChannel, ApprovalState,
    MAX_AGENT_STREAM_CHANNELS, MAX_PENDING_APPROVALS, PendingApproval, ScopedAgentAccount,
    ScopedAgentPolicy, agent_overview_json, policy_from_query,
};
pub use channel_accounting::{
    ChannelState, SETTLE_MARGIN_SECS, STREAM_CHALLENGE_TTL_SECS, STREAM_SCHEME, StreamChallenge,
    StreamIncome, StreamOpenRequest, StreamResource, StreamTerms, VoucherError,
};
pub use http402_auth::{DEFAULT_402_TTL_SECS, Http402Challenge, Http402Credential, Http402Gate};
pub use mcp_jsonrpc::{
    handle_mcp_jsonrpc, handle_mcp_jsonrpc_opt_gate, handle_mcp_jsonrpc_with_streams,
};
pub use reverse_proxy::{
    DEFAULT_MAX_PROXY_RESPONSE_BYTES, DEFAULT_PROXY_MOUNT_PREFIX, DEFAULT_PROXY_PRICE_BITS,
    DEFAULT_PROXY_TIMEOUT, HEADER_PAID_BITS, HEADER_PAYMENT_ID, HEADER_PAYMENT_MODE,
    HEADER_STREAM_VOUCHER, PaidProxyConfig, PaymentMode, ProxiedHttpResponse, ProxyError,
    UpstreamTarget, extract_raw_headers, forward_paid_request, split_and_validate_target,
    validate_upstream_ip,
};
pub use stream_server::{
    Allowance, MAX_PENDING_SETTLEMENTS, MAX_STREAM_SESSIONS, StreamHub, now_unix, serve_stream,
};
pub use unit_framer::{MAX_UNIT_BYTES, StreamUnit, UnitFramer};
