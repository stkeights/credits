// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Model Context Protocol (`MCP` `2025-03-26`) JSON-RPC 2.0 server (`POST /mcp`) for `HTTP 402`
//! single-call and metered streaming AI-agent payments.

use xcr_http_kit::{extract_json_id, extract_json_str, extract_json_u64, json_escape};
use xcr_primitives::{Address, Hash32};
use xcr_sdk::hex_decode_array;

use crate::agent_allowance::ScopedAgentAccount;
use crate::channel_accounting::StreamChallenge;
use crate::http402_auth::{Http402Challenge, Http402Gate};
use crate::stream_server::{StreamHub, now_unix};

/// Handles a **Model Context Protocol (`MCP` JSON-RPC 2.0)** request on `POST /mcp`.
pub fn handle_mcp_jsonrpc(
    raw_json: &str,
    agent: &mut ScopedAgentAccount,
    gate: &mut Http402Gate,
) -> String {
    handle_mcp_jsonrpc_with_streams(raw_json, agent, gate, None)
}

/// [`handle_mcp_jsonrpc`] for a gateway that also sells streams: `streams` issues the challenges
/// of `xcr_issue_stream_challenge`.
pub fn handle_mcp_jsonrpc_with_streams(
    raw_json: &str,
    agent: &mut ScopedAgentAccount,
    gate: &mut Http402Gate,
    streams: Option<&StreamHub>,
) -> String {
    handle_mcp_jsonrpc_opt_gate(raw_json, agent, Some(gate), streams)
}

/// [`handle_mcp_jsonrpc`] supporting locked-wallet operation (`gate = None`).
pub fn handle_mcp_jsonrpc_opt_gate(
    raw_json: &str,
    agent: &mut ScopedAgentAccount,
    gate: Option<&mut Http402Gate>,
    streams: Option<&StreamHub>,
) -> String {
    let id_raw = extract_json_id(raw_json).unwrap_or_else(|| "null".to_owned());
    let Some(method) = extract_json_str(raw_json, "method") else {
        return format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":-32600,"message":"missing method"}}}}"#
        );
    };
    let now = now_unix();

    match method.as_str() {
        "initialize" => format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"xcr-gateway-mcp","version":"{}"}}}}}}"#,
            xcr_primitives::FULL_VERSION
        ),
        "notifications/initialized" | "ping" => {
            format!(r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{}}}}"#)
        }
        "tools/list" => format!(
            r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"tools":[{},{},{},{},{},{},{},{},{}]}}}}"#,
            r#"{"name":"xcr_agent_budget","description":"Inspect the scoped AI agent's remaining daily and per-call XCR budget.","inputSchema":{"type":"object","properties":{}}}"#,
            r#"{"name":"xcr_parse_402_challenge","description":"Parse a WWW-Authenticate: XCR-402 header and check whether it fits the agent's spending policy.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"}},"required":["www_authenticate"]}}"#,
            r#"{"name":"xcr_pay_402","description":"Pay an HTTP 402 XCR-402 challenge in ~200ms using the scoped agent key and return the Authorization header.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"}},"required":["www_authenticate"]}}"#,
            r#"{"name":"xcr_issue_402_challenge","description":"Issue a signed HTTP 402 XCR-402 challenge to monetize an agent tool or API endpoint.","inputSchema":{"type":"object","properties":{"resource":{"type":"string"},"amount_xcr":{"type":"string"}},"required":["resource","amount_xcr"]}}"#,
            r#"{"name":"xcr_stream_parse_challenge","description":"Parse a WWW-Authenticate: XCR-402-Stream header: the unit, price per unit, voucher interval and credit window of a metered stream, what a channel of deposit_xcr would allow, and whether it fits the agent's spending policy.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"},"deposit_xcr":{"type":"string"}},"required":["www_authenticate","deposit_xcr"]}}"#,
            r#"{"name":"xcr_stream_open","description":"Sign the opening of a payment channel of deposit_xcr for an XCR-402-Stream challenge with the scoped agent key. Returns open_request, the JSON body to POST to the seller's /api/402/stream/open. The deposit is the most the stream can ever cost.","inputSchema":{"type":"object","properties":{"www_authenticate":{"type":"string"},"deposit_xcr":{"type":"string"}},"required":["www_authenticate","deposit_xcr"]}}"#,
            r#"{"name":"xcr_stream_voucher","description":"Sign the channel voucher that pays for units_received units of a stream (the total received so far, not the units since the last voucher). Returns the xcrchan1_ voucher to POST to the seller's /api/402/stream/voucher?session=ID. Call it at least every voucher_interval_units units, only for units actually received.","inputSchema":{"type":"object","properties":{"channel_id":{"type":"string"},"units_received":{"type":"integer"}},"required":["channel_id","units_received"]}}"#,
            r#"{"name":"xcr_stream_reclaim","description":"For every streaming channel of this agent whose seller grace period has passed (three days after the channel expired), reclaim what it still holds with the agent's signature, ask the node what it paid the seller, and take the unspent part off today's spending. Channels still in their grace period are left for a later call. Returns the amount returned and the budget left.","inputSchema":{"type":"object","properties":{}}}"#,
            r#"{"name":"xcr_issue_stream_challenge","description":"Issue an XCR-402-Stream challenge for one of this gateway's metered stream resources.","inputSchema":{"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"]}}"#,
        ),
        "tools/call" => {
            let Some(tool_name) = extract_json_str(raw_json, "name") else {
                return mcp_err(&id_raw, -32602, "missing tool name");
            };
            match tool_name.as_str() {
                "xcr_agent_budget" => {
                    let rem = agent.remaining_today(now);
                    let text = format!(
                        r#"{{"paused":{},"max_per_call":"{}","max_per_day":"{}","confirm_above":"{}","max_paid_calls_per_minute":{},"spent_today":"{}","remaining_today":"{}","calls_paid_today":{}}}"#,
                        agent.policy.paused,
                        agent.policy.max_per_call.format_symbolic(),
                        agent.policy.max_per_day.format_symbolic(),
                        agent.policy.confirm_above.format_symbolic(),
                        agent.policy.max_paid_calls_per_minute,
                        agent.spent_today.format_symbolic(),
                        rem.format_symbolic(),
                        agent.calls_paid_today,
                    );
                    mcp_tool_ok(&id_raw, &text)
                }
                "xcr_parse_402_challenge" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = Http402Challenge::parse_header(&hdr) else {
                        return mcp_tool_err(&id_raw, "malformed WWW-Authenticate XCR-402 header");
                    };
                    match agent.check_challenge(&ch, now) {
                        Ok(()) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"allowed":true,"needs_owner_approval":{},"challenge_id":"{}","amount":"{}","recipient":"{}","resource":"{}"}}"#,
                                ch.amount.saturating_add(ScopedAgentAccount::pay_402_fee())
                                    > agent.policy.confirm_above,
                                json_escape(&ch.challenge_id),
                                ch.amount.format_symbolic(),
                                json_escape(&ch.recipient),
                                json_escape(&ch.resource),
                            ),
                        ),
                        Err(reason) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"allowed":false,"reason":"{}","amount":"{}"}}"#,
                                json_escape(&reason),
                                ch.amount.format_symbolic(),
                            ),
                        ),
                    }
                }
                "xcr_pay_402" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = Http402Challenge::parse_header(&hdr) else {
                        return mcp_tool_err(&id_raw, "malformed WWW-Authenticate XCR-402 header");
                    };
                    match agent.pay_challenge(&ch, now) {
                        Ok(cred) => {
                            let auth = cred.to_authorization_header();
                            mcp_tool_ok(
                                &id_raw,
                                &format!(
                                    r#"{{"paid":true,"tx_id":"{}","authorization_header":"{}"}}"#,
                                    json_escape(&cred.tx_id),
                                    json_escape(&auth),
                                ),
                            )
                        }
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_issue_402_challenge" => {
                    let Some(gate) = gate else {
                        return mcp_tool_err(&id_raw, "wallet is locked");
                    };
                    let raw_resource = extract_json_str(raw_json, "resource")
                        .unwrap_or_else(|| "/api/paid".into());
                    let resource = match validate_mcp_402_resource(&raw_resource) {
                        Ok(r) => r,
                        Err(why) => return mcp_tool_err(&id_raw, why),
                    };
                    let amt_str =
                        extract_json_str(raw_json, "amount_xcr").unwrap_or_else(|| "0.01".into());
                    let Some(amt) = xcr_sdk::parse_decimal_xcr(&amt_str) else {
                        return mcp_tool_err(&id_raw, "invalid amount_xcr decimal");
                    };
                    if amt.is_zero() {
                        return mcp_tool_err(&id_raw, "amount_xcr must be > 0");
                    }
                    if let Some(min_price) = gate.resource_price(&resource)
                        && amt < min_price
                    {
                        return mcp_tool_err(
                            &id_raw,
                            &format!(
                                "amount_xcr {} is below configured minimum price {} for resource {}",
                                amt.format_symbolic(),
                                min_price.format_symbolic(),
                                resource
                            ),
                        );
                    }
                    let ch = gate.issue_challenge(&resource, amt, now);
                    let hdr = ch.to_www_authenticate_header();
                    mcp_tool_ok(
                        &id_raw,
                        &format!(
                            r#"{{"challenge_id":"{}","www_authenticate":"{}","expires_unix":{}}}"#,
                            json_escape(&ch.challenge_id),
                            json_escape(&hdr),
                            ch.expires_unix,
                        ),
                    )
                }
                "xcr_stream_parse_challenge" | "xcr_stream_open" => {
                    let Some(hdr) = extract_json_str(raw_json, "www_authenticate") else {
                        return mcp_err(&id_raw, -32602, "missing www_authenticate");
                    };
                    let Some(ch) = StreamChallenge::parse_header(&hdr) else {
                        return mcp_tool_err(
                            &id_raw,
                            "malformed WWW-Authenticate XCR-402-Stream header",
                        );
                    };
                    let Some(deposit) = extract_json_str(raw_json, "deposit_xcr")
                        .and_then(|s| xcr_sdk::parse_decimal_xcr(&s))
                        .filter(|a| !a.is_zero())
                    else {
                        return mcp_tool_err(&id_raw, "invalid deposit_xcr decimal");
                    };
                    let terms = format!(
                        r#""resource":"{}","payee":"{}","unit":"{}","price_pico_per_unit":{},"voucher_interval_units":{},"credit_units":{},"seller_max_unpaid_bits":{},"max_units":{},"deposit":"{}","units_deposit_pays_for":{},"buyer_max_spend":"{}""#,
                        json_escape(&ch.resource),
                        json_escape(&ch.payee),
                        ch.terms.unit.as_str(),
                        ch.terms.price_pico_per_unit,
                        ch.terms.voucher_interval_units,
                        ch.terms.credit_units,
                        ch.max_unpaid_bits,
                        ch.terms.max_units,
                        deposit.format_symbolic(),
                        ch.terms
                            .units_covered(deposit.bits())
                            .min(ch.terms.max_units),
                        deposit
                            .saturating_add(agent.stream_open_fee_for_account())
                            .format_symbolic(),
                    );
                    if tool_name == "xcr_stream_parse_challenge" {
                        let verdict = match agent.check_stream_challenge(&ch, deposit, now) {
                            Ok(()) => r#""allowed":true"#.to_owned(),
                            Err(reason) => {
                                format!(r#""allowed":false,"reason":"{}""#, json_escape(&reason))
                            }
                        };
                        return mcp_tool_ok(&id_raw, &format!("{{{verdict},{terms}}}"));
                    }
                    match agent.open_stream_channel(&ch, deposit, now) {
                        Ok(req) => {
                            let payee = hex_decode_array::<32>(&ch.payee)
                                .map(Address::from_bytes)
                                .unwrap_or_default();
                            mcp_tool_ok(
                                &id_raw,
                                &format!(
                                    r#"{{"opened":true,"channel_id":"{}","expiry_unix":{},"open_request":"{}",{terms}}}"#,
                                    req.channel_id(&agent.network.chain_domain(), &payee)
                                        .to_hex(),
                                    req.expiry_unix,
                                    json_escape(&req.to_json()),
                                ),
                            )
                        }
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_stream_voucher" => {
                    let Some(channel_id) = extract_json_str(raw_json, "channel_id")
                        .and_then(|s| hex_decode_array::<32>(&s))
                        .map(Hash32::from_bytes)
                    else {
                        return mcp_err(&id_raw, -32602, "missing or malformed channel_id");
                    };
                    let Some(units) = extract_json_u64(raw_json, "units_received") else {
                        return mcp_err(&id_raw, -32602, "missing units_received");
                    };
                    match agent.sign_stream_voucher(&channel_id, units, now) {
                        Ok(v) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"voucher":"{}","cumulative_bits":{},"units_paid_for":{units}}}"#,
                                v.to_uri(),
                                v.cumulative_amount.bits(),
                            ),
                        ),
                        Err(e) => mcp_tool_err(&id_raw, &e),
                    }
                }
                "xcr_stream_reclaim" => {
                    let returned = agent.reclaim_stream_deposits(now);
                    mcp_tool_ok(
                        &id_raw,
                        &format!(
                            r#"{{"returned":"{}","returned_bits":{},"spent_today":"{}","remaining_today":"{}"}}"#,
                            returned.format_symbolic(),
                            returned.bits(),
                            agent.spent_today.format_symbolic(),
                            agent.remaining_today(now).format_symbolic(),
                        ),
                    )
                }
                "xcr_issue_stream_challenge" => {
                    let Some(resource) = extract_json_str(raw_json, "resource") else {
                        return mcp_err(&id_raw, -32602, "missing resource");
                    };
                    match streams.and_then(|h| h.issue_challenge(&resource, now)) {
                        Some(ch) => mcp_tool_ok(
                            &id_raw,
                            &format!(
                                r#"{{"challenge_id":"{}","www_authenticate":"{}","expires_unix":{},"max_unpaid_bits":{}}}"#,
                                json_escape(&ch.challenge_id),
                                json_escape(&ch.to_www_authenticate_header()),
                                ch.expires_unix,
                                ch.max_unpaid_bits,
                            ),
                        ),
                        None => mcp_tool_err(
                            &id_raw,
                            "this gateway has no stream resource of that name (see --stream)",
                        ),
                    }
                }
                _ => mcp_err(&id_raw, -32601, "unknown MCP tool"),
            }
        }
        _ => mcp_err(&id_raw, -32601, "method not found"),
    }
}

fn validate_mcp_402_resource(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty()
        || raw.len() > 256
        || !raw.starts_with('/')
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'\\' | b'#'))
    {
        return Err(
            "resource must be a clean `/` path of 1 to 256 printable non-whitespace ASCII characters",
        );
    }
    let (clean, query) = crate::reverse_proxy::split_and_validate_target(raw)
        .map_err(|_| "resource contains path traversal or invalid percent-encoding")?;
    Ok(match query {
        Some(q) => format!("{clean}?{q}"),
        None => clean,
    })
}

fn mcp_tool_ok(id_raw: &str, text: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"content":[{{"type":"text","text":"{}"}}],"isError":false}}}}"#,
        json_escape(text)
    )
}

fn mcp_tool_err(id_raw: &str, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"content":[{{"type":"text","text":"{}"}}],"isError":true}}}}"#,
        json_escape(msg)
    )
}

fn mcp_err(id_raw: &str, code: i32, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":{code},"message":"{}"}}}}"#,
        json_escape(msg)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_allowance::ScopedAgentPolicy;
    use std::collections::BTreeSet;
    use xcr_consensus::NetworkProfile;
    use xcr_primitives::Amount;

    #[test]
    fn mcp_server_enforces_per_call_and_daily_agent_caps() {
        let mut gate = Http402Gate::with_secret(
            [0x77; 32],
            "address/private:shop".to_owned(),
            "xcr-mainnet-2027",
        );
        let policy = ScopedAgentPolicy {
            max_per_call: Amount::from_chips(10).unwrap(),
            max_per_day: Amount::from_chips(25).unwrap(),
            allowed_recipients: BTreeSet::new(),
            paused: false,
            ..ScopedAgentPolicy::default()
        };
        let mut agent = ScopedAgentAccount::new(
            None,
            policy,
            NetworkProfile::Mainnet,
            "127.0.0.1:9500".parse().unwrap(),
        );

        let init = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            &mut agent,
            &mut gate,
        );
        assert!(init.contains("xcr-gateway-mcp"));

        let tools = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &mut agent,
            &mut gate,
        );
        assert!(tools.contains("xcr_pay_402"));

        let now = now_unix();
        let expensive = gate.issue_challenge("/v1/big-model", Amount::from_chips(50).unwrap(), now);
        assert!(agent.check_challenge(&expensive, now).is_err());

        let small = gate.issue_challenge("/v1/embed", Amount::from_chips(5).unwrap(), now);
        assert!(agent.check_challenge(&small, now).is_ok());

        // Regression (H-6): MCP `xcr_issue_402_challenge` enforces configured resource prices
        // (including percent-encoded paths) and validates `resource`.
        gate.set_resource_price("/proxy/v1/chat", Amount::from_credits(1).unwrap());
        let underpriced = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xcr_issue_402_challenge","arguments":{"resource":"/proxy/v1/%63hat","amount_xcr":"0.01"}}}"#,
            &mut agent,
            &mut gate,
        );
        assert!(underpriced.contains(r#""isError":true"#), "{underpriced}");
        let bad_res = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xcr_issue_402_challenge","arguments":{"resource":"../evil","amount_xcr":"1"}}}"#,
            &mut agent,
            &mut gate,
        );
        assert!(bad_res.contains(r#""isError":true"#), "{bad_res}");
        let ok_res = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xcr_issue_402_challenge","arguments":{"resource":"/proxy/v1/chat","amount_xcr":"1"}}}"#,
            &mut agent,
            &mut gate,
        );
        assert!(ok_res.contains(r#""isError":false"#), "{ok_res}");
    }
}
