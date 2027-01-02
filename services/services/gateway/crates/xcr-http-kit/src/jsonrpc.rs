// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! **`JSON-RPC 2.0` Developer Endpoint** (`POST /rpc`).
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing existing `JSON-RPC 2.0` method names (`xcr_*`), request parameter layouts, response
//! schemas, or error codes breaks deployed SDKs, explorers, wallets, and third-party indexers.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Hash32};
use xcr_sdk::{CredEvalContext, CredScript, decode_witness_stack, hex_decode, hex_encode};
use xcr_state::{StateLeaf, verify_account_inclusion_proof};

use crate::json::{extract_json_id, extract_json_str, extract_json_u64, json_escape};

/// Returns `true` iff `req` is a stateless, cryptographically signed Mainnet user/contract
/// transaction admitted for broadcast via `xcr_sendRawTransaction`.
///
/// Strictly blocks privileged admin/node-local RPCs (`ShutdownDaemon`,
/// `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`, `SubmitLocalityBridgeCommit`,
/// `WithAdminToken`, `WithCookie`), read-only queries, and unauthenticated directory/announcement
/// helpers.
pub fn is_admitted_raw_transaction(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::SubmitBulletproofFastPay { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::ClaimStealthUtxoV3 { .. }
            | NodeRpcRequest::PqPoolTransact { .. }
            | NodeRpcRequest::SubmitEraMigrationRevival { .. }
            | NodeRpcRequest::SubmitEmergencyPoolExit { .. }
            | NodeRpcRequest::LockHtlc { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::OpenPayChannel { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::CashOrCancelCheck { .. }
            | NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            | NodeRpcRequest::PostSwapOffer { .. }
            | NodeRpcRequest::AcceptSwapOffer { .. }
            | NodeRpcRequest::CancelSwapOffer { .. }
            | NodeRpcRequest::LockScriptVault { .. }
            | NodeRpcRequest::SpendScriptVault { .. }
            | NodeRpcRequest::ExecuteLimitedKey { .. }
            | NodeRpcRequest::AdjustLimitedKey(..)
            | NodeRpcRequest::IssueToken { .. }
            | NodeRpcRequest::SendToken { .. }
            | NodeRpcRequest::CreateGroupPledge { .. }
            | NodeRpcRequest::JoinGroupPledge { .. }
            | NodeRpcRequest::FinalizeGroupPledge { .. }
            | NodeRpcRequest::CreateMilestonePledge { .. }
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::PlaceOrder { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ConvertingPayment { .. }
            | NodeRpcRequest::TokenFeeTransfer { .. }
            | NodeRpcRequest::RegisterOrTransferHandle { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ParallelLanePay { .. }
            | NodeRpcRequest::ParallelLanePayV2 { .. }
            | NodeRpcRequest::LaneAdvance { .. }
            | NodeRpcRequest::ExecuteBundle { .. }
            | NodeRpcRequest::IssueOrTransferDeed { .. }
            | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            | NodeRpcRequest::PollAction { .. }
            | NodeRpcRequest::SubmitHolderSignal { .. }
            | NodeRpcRequest::SetDepositFilter { .. }
            | NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            | NodeRpcRequest::SubmitPriceReport { .. }
            | NodeRpcRequest::LocalCurrencyPayment { .. }
            | NodeRpcRequest::FreeDailyTransfer { .. }
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateCancellableSend { .. }
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::RegisterCopilot { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::OpenOfflineAllowance { .. }
            | NodeRpcRequest::ClaimOfflinePayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::RegisterGuardianKey(..)
            | NodeRpcRequest::VaultDeposit(..)
            | NodeRpcRequest::VaultQueueWithdrawal(..)
            | NodeRpcRequest::VaultEmergencyCancel(..)
            | NodeRpcRequest::SetLegacySplitPolicy(..)
            | NodeRpcRequest::ProofOfLife(..)
            | NodeRpcRequest::CancelLegacyClaim(..)
            | NodeRpcRequest::RotateAccountKey(..)
            | NodeRpcRequest::RegisterEscapeKey(..)
            | NodeRpcRequest::ReplaceEscapeKey(..)
            | NodeRpcRequest::CreateRecurringMandate { .. }
            | NodeRpcRequest::PullRecurringMandate { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
    )
}

/// Handles a raw `POST /rpc` body and returns a valid `JSON-RPC 2.0` response string.
pub fn handle_jsonrpc_post(body: &str, primary_node: SocketAddr) -> String {
    handle_jsonrpc_post_inner(body, primary_node, true)
}

/// Handles a raw `POST /rpc` body in strict read-only mode (for public explorers):
/// `xcr_sendRawTransaction` is blocked so unauthenticated callers cannot relay transactions.
pub fn handle_jsonrpc_post_readonly(body: &str, primary_node: SocketAddr) -> String {
    handle_jsonrpc_post_inner(body, primary_node, false)
}

fn handle_jsonrpc_post_inner(
    body: &str,
    primary_node: SocketAddr,
    allow_broadcast: bool,
) -> String {
    let id_val = extract_rpc_id(body);
    let Some(method) = extract_rpc_str(body, "method") else {
        return rpc_err(&id_val, -32600, "Invalid Request: missing `method`");
    };

    let timeout = Duration::from_millis(1_800);
    match method.as_str() {
        "xcr_chainInfo" => {
            match rpc_call(primary_node, &NodeRpcRequest::GetNetworkTelemetry, timeout) {
                Ok(NodeRpcResponse::NetworkTelemetry {
                    epoch,
                    circulating_supply,
                    total_burned,
                    finalized_tx_count,
                    state_root,
                    validator_address,
                    connected_peers,
                    active_miners,
                    peers_seen_24h,
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"epoch":{},"circulating_supply":"{}","total_burned":"{}","finalized_txs":{},"active_miners":{},"connected_peers":{},"peers_seen_24h":{},"validator":"{}","state_root":"{}"}}"#,
                        epoch.0,
                        circulating_supply.format_symbolic(),
                        total_burned.format_symbolic(),
                        finalized_tx_count,
                        active_miners,
                        connected_peers,
                        peers_seen_24h,
                        validator_address,
                        state_root
                    ),
                ),
                _ => rpc_err(&id_val, -32001, "validator telemetry unavailable"),
            }
        }

        "xcr_getBalance" | "xcr_getMerkleProof" => {
            let addr_q = extract_rpc_str(body, "address").unwrap_or_default();
            if addr_q.len() < 6 {
                return rpc_err(&id_val, -32602, "pass `\"address\":\"address:…\"`");
            }
            match rpc_call(
                primary_node,
                &NodeRpcRequest::InspectQuery { query: addr_q },
                timeout,
            ) {
                Ok(NodeRpcResponse::InspectResult {
                    kind: 1,
                    target_hex,
                    address,
                    balance,
                    nonce,
                    daily_limit,
                    daily_spent,
                    current_day,
                    key_record_commitment,
                    public_key,
                    last_touched_epoch,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                }) => {
                    let verified = verify_account_inclusion_proof(
                        &inclusion_proof_bytes,
                        &StateLeaf {
                            address,
                            balance,
                            nonce,
                            daily_limit,
                            daily_spent,
                            current_day,
                            key_record_commitment,
                            public_key,
                            last_touched_epoch,
                        },
                        &authenticated_root,
                    );
                    let proof_hex = hex_encode(&inclusion_proof_bytes);
                    rpc_ok(
                        &id_val,
                        &format!(
                            r#"{{"found":true,"pocket":"{}","address_hex":"{}","balance":"{}","balance_bits":{},"nonce":{},"epoch":{},"merkle_verified":{},"proof_bytes":{},"proof_hex":"{}","authenticated_root":"{}"}}"#,
                            json_escape(&target_hex),
                            Hash32(address.0),
                            balance.format_symbolic(),
                            balance.bits(),
                            nonce,
                            epoch.0,
                            verified,
                            inclusion_proof_bytes.len(),
                            proof_hex,
                            authenticated_root
                        ),
                    )
                }
                _ => rpc_ok(&id_val, r#"{"found":false}"#),
            }
        }

        "xcr_supplyCheck" => match rpc_call(
            primary_node,
            &NodeRpcRequest::GetSupplyAndContractsSummary,
            timeout,
        ) {
            Ok(NodeRpcResponse::SupplyAndContractsSummary {
                accounts_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
                delta_conserved,
                open_script_vaults,
                group_pledges,
            }) => {
                let mut out = String::with_capacity(280 + group_pledges.len() * 160);
                let _ = write!(
                    out,
                    r#"{{"pockets_total":"{}","stealth_utxos_total":"{}","locked_contracts_total":"{}","circulating_supply":"{}","total_burned":"{}","delta_conservation_verified":{},"open_script_vaults":{},"group_pledges":["#,
                    accounts_total.format_symbolic(),
                    stealth_utxos_total.format_symbolic(),
                    locked_contracts_total.format_symbolic(),
                    circulating_supply.format_symbolic(),
                    total_burned.format_symbolic(),
                    delta_conserved,
                    open_script_vaults,
                );
                for (i, (cid, title, pl, goal, dl, st)) in group_pledges.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"group_pledge_id":"{}","title":"{}","pledged":"{}","goal":"{}","deadline_unix":{},"status":{}}}"#,
                        cid,
                        json_escape(title),
                        pl.format_symbolic(),
                        goal.format_symbolic(),
                        dl,
                        st
                    );
                }
                out.push_str("]}");
                rpc_ok(&id_val, &out)
            }
            _ => rpc_err(&id_val, -32002, "supply audit RPC failed"),
        },

        "xcr_getTokens" => match rpc_call(
            primary_node,
            &NodeRpcRequest::GetTokenBalances { owner: None },
            timeout,
        ) {
            Ok(NodeRpcResponse::AssetPortfolio { assets }) => {
                let mut out = String::with_capacity(32 + assets.len() * 140);
                out.push_str(r#"{"assets":["#);
                for (i, (aid, ticker, sup, dec, bal)) in assets.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"asset_id":"{}","ticker":"{}","total_supply":{},"decimals":{},"balance":{}}}"#,
                        aid,
                        json_escape(ticker),
                        sup,
                        dec,
                        bal
                    );
                }
                out.push_str("]}");
                rpc_ok(&id_val, &out)
            }
            _ => rpc_err(&id_val, -32003, "asset portfolio RPC failed"),
        },

        "xcr_simulateScript" => {
            let script_uri = extract_rpc_str(body, "script").unwrap_or_default();
            let Some(script) = CredScript::from_uri(&script_uri) else {
                return rpc_err(&id_val, -32602, "invalid `xcrscript1_...` URI");
            };
            let wit_hex = extract_rpc_str(body, "witness_hex").unwrap_or_default();
            let witness = if wit_hex.is_empty() {
                Vec::new()
            } else {
                match hex_decode(&wit_hex).and_then(|b| decode_witness_stack(&b)) {
                    Some(w) => w,
                    None => return rpc_err(&id_val, -32602, "invalid witness_hex"),
                }
            };
            let now_unix = extract_rpc_u64(body, "now_unix").unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            let result = script.evaluate(
                &witness,
                &CredEvalContext {
                    spend_digest: Hash32::ZERO,
                    now_unix,
                    primary_recipient: Address::default(),
                },
            );
            rpc_ok(
                &id_val,
                &format!(
                    r#"{{"script_hash":"{}","op_count":{},"evaluated":{},"gas_burned":0}}"#,
                    script.script_hash(),
                    script.ops.len(),
                    result
                ),
            )
        }

        "xcr_resolveName" => {
            let name = extract_rpc_str(body, "name").unwrap_or_default();
            match rpc_call(
                primary_node,
                &NodeRpcRequest::ResolveHandle { name },
                timeout,
            ) {
                Ok(NodeRpcResponse::HandleResolution {
                    found,
                    normalized_name,
                    owner,
                    stealth_uri,
                    owner_since_epoch,
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"found":{},"handle":"@{}","owner_pocket":"{}","owner_hex":"{}","stealth_uri":"{}","owner_since_epoch":{}}}"#,
                        found,
                        json_escape(&normalized_name),
                        owner.short_hex(),
                        Hash32(owner.0),
                        json_escape(&stealth_uri),
                        owner_since_epoch
                    ),
                ),
                _ => rpc_err(&id_val, -32004, "handle resolution RPC failed"),
            }
        }

        "xcr_getOrderbook" => match rpc_call(
            primary_node,
            &NodeRpcRequest::GetOrderBook { asset_id: None },
            timeout,
        ) {
            Ok(NodeRpcResponse::OrderBookSnapshot { orders }) => {
                let mut out = String::with_capacity(32 + orders.len() * 192);
                out.push_str(r#"{"orders":["#);
                for (i, (oid, maker, aid, is_sell, rem, price, esc)) in orders.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"order_id":"{}","maker":"{}","asset_id":"{}","side":"{}","remaining_units":{},"price_bits_per_unit":{},"escrowed_xcr":"{}"}}"#,
                        oid,
                        maker.short_hex(),
                        aid,
                        if *is_sell { "ASK" } else { "BID" },
                        rem,
                        price,
                        esc.format_symbolic()
                    );
                }
                out.push_str("]}");
                rpc_ok(&id_val, &out)
            }
            _ => rpc_err(&id_val, -32005, "order book RPC failed"),
        },

        "xcr_getDeeds" => match rpc_call(
            primary_node,
            &NodeRpcRequest::GetDeedsAndEndorsements {
                owner_or_subject: None,
                lane_id: 1,
            },
            timeout,
        ) {
            Ok(NodeRpcResponse::LaneAndDeedSnapshot {
                deeds,
                endorsements,
                ..
            }) => {
                let mut out = String::with_capacity(64 + (deeds.len() + endorsements.len()) * 200);
                out.push_str(r#"{"deeds":["#);
                for (i, (aid, iss, own, col, title, chash)) in deeds.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"deed_id":"{}","issuer":"{}","owner":"{}","collection":"{}","title":"{}","content_hash":"{}"}}"#,
                        aid,
                        iss.short_hex(),
                        own.short_hex(),
                        json_escape(col),
                        json_escape(title),
                        chash
                    );
                }
                out.push_str(r#"],"endorsements":["#);
                for (i, (id, att, sub, sch, comm, exp, rev)) in endorsements.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"endorsement_id":"{}","endorser":"{}","subject":"{}","schema":"{}","claim_commitment":"{}","expiry_unix":{},"revoked":{}}}"#,
                        id,
                        att.short_hex(),
                        sub.short_hex(),
                        json_escape(sch),
                        comm,
                        exp,
                        rev
                    );
                }
                out.push_str("]}");
                rpc_ok(&id_val, &out)
            }
            _ => rpc_err(&id_val, -32006, "deed/endorsement RPC failed"),
        },

        "xcr_getPolls" => match rpc_call(primary_node, &NodeRpcRequest::GetPollSummary, timeout) {
            Ok(NodeRpcResponse::PollSnapshot {
                polls,
                total_delegates,
            }) => {
                let mut out = String::with_capacity(64 + polls.len() * 192);
                let _ = write!(out, r#"{{"total_delegates":{total_delegates},"polls":["#);
                for (i, (pid, title, pkey, pval, yes_b, no_b, abs_b, dl)) in
                    polls.iter().enumerate()
                {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(
                        out,
                        r#"{{"poll_id":"{}","title":"{}","param_key":"{}","param_value":{},"yes_bits":{},"no_bits":{},"abstain_bits":{},"deadline_unix":{}}}"#,
                        pid,
                        json_escape(title),
                        json_escape(pkey),
                        pval,
                        yes_b,
                        no_b,
                        abs_b,
                        dl
                    );
                }
                out.push_str("]}");
                rpc_ok(&id_val, &out)
            }
            _ => rpc_err(&id_val, -32007, "polls RPC failed"),
        },

        "xcr_getLiquidityPools" | "xcr_getPrices" => {
            match rpc_call(primary_node, &NodeRpcRequest::GetPoolsAndPrices, timeout) {
                Ok(NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds }) => {
                    let mut out = String::with_capacity(64 + (pools.len() + feeds.len()) * 160);
                    out.push_str(r#"{"liquidity_pools":["#);
                    for (i, (aid, ticker, rxcr, rast, lp)) in pools.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        let _ = write!(
                            out,
                            r#"{{"asset_id":"{}","ticker":"{}","reserve_xcr":"{}","reserve_asset":{},"total_lp_shares":{}}}"#,
                            aid,
                            json_escape(ticker),
                            rxcr.format_symbolic(),
                            rast,
                            lp
                        );
                    }
                    out.push_str(r#"],"price_feeds":["#);
                    for (i, (fid, med, cnt, ts)) in feeds.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        let _ = write!(
                            out,
                            r#"{{"feed_id":"{}","median_micros":{},"median_decimal":"{}.{:06}","reporters":{},"updated_unix":{}}}"#,
                            json_escape(fid),
                            med,
                            med / 1_000_000,
                            med % 1_000_000,
                            cnt,
                            ts
                        );
                    }
                    out.push_str("]}");
                    rpc_ok(&id_val, &out)
                }
                _ => rpc_err(&id_val, -32010, "pools and prices RPC failed"),
            }
        }

        "xcr_sendRawTransaction" => {
            if !allow_broadcast {
                return rpc_err(
                    &id_val,
                    -32601,
                    "blocked: xcr_sendRawTransaction is disabled on read-only endpoints",
                );
            }
            let raw_hex = extract_rpc_str(body, "raw_tx_hex")
                .or_else(|| extract_rpc_str(body, "raw_tx"))
                .unwrap_or_default();
            let Some(raw_bytes) = hex_decode(raw_hex.trim()) else {
                return rpc_err(
                    &id_val,
                    -32602,
                    "pass hex-encoded signed RPC packet in `raw_tx_hex`",
                );
            };
            let Some(decoded_req) = NodeRpcRequest::decode(&raw_bytes) else {
                return rpc_err(&id_val, -32602, "malformed signed transaction packet");
            };
            if !is_admitted_raw_transaction(&decoded_req) {
                return rpc_err(
                    &id_val,
                    -32600,
                    "blocked: only signed user/contract transactions allowed on xcr_sendRawTransaction",
                );
            }
            match rpc_call(primary_node, &decoded_req, timeout) {
                Ok(NodeRpcResponse::FastPayReceipt {
                    accepted,
                    tx_id,
                    finality_latency_ms,
                    new_state_root,
                    message,
                    ..
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"accepted":{},"tx_id":"{}","finality_latency_ms":{},"state_root":"{}","message":"{}"}}"#,
                        accepted,
                        tx_id,
                        finality_latency_ms,
                        new_state_root,
                        json_escape(&message)
                    ),
                ),
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"accepted":{},"tx_id":"{}","amount":"{}","state_root":"{}","message":"{}"}}"#,
                        accepted,
                        contract_id,
                        amount.format_symbolic(),
                        new_state_root,
                        json_escape(&message)
                    ),
                ),
                Ok(NodeRpcResponse::ContractPending {
                    op_id,
                    retry_after_ms,
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"accepted":true,"pending":true,"tx_id":"{}","retry_after_ms":{}}}"#,
                        op_id, retry_after_ms
                    ),
                ),
                Ok(NodeRpcResponse::StealthClaimReceipt {
                    accepted,
                    claimed_amount,
                    new_state_root,
                    message,
                    ..
                }) => rpc_ok(
                    &id_val,
                    &format!(
                        r#"{{"accepted":{},"amount":"{}","state_root":"{}","message":"{}"}}"#,
                        accepted,
                        claimed_amount.format_symbolic(),
                        new_state_root,
                        json_escape(&message)
                    ),
                ),
                _ => rpc_err(&id_val, -32008, "validator broadcast timed out"),
            }
        }

        _ => rpc_err(&id_val, -32601, "Method not found"),
    }
}

fn rpc_ok(id_raw: &str, result_json: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{result_json}}}"#)
}

fn rpc_err(id_raw: &str, code: i32, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_raw},"error":{{"code":{code},"message":"{}"}}}}"#,
        json_escape(msg)
    )
}

fn extract_rpc_id(s: &str) -> String {
    extract_json_id(s).unwrap_or_else(|| "null".to_owned())
}

fn extract_rpc_str(s: &str, key: &str) -> Option<String> {
    extract_json_str(s, key)
}

fn extract_rpc_u64(s: &str, key: &str) -> Option<u64> {
    extract_json_u64(s, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::is_valid_json_object;

    #[test]
    fn readonly_rpc_blocks_send_raw_transaction_and_sanitizes_malformed_ids() {
        let dummy: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let resp = handle_jsonrpc_post_readonly(
            r#"{"jsonrpc":"2.0","id":7,"method":"xcr_sendRawTransaction","params":{"raw_tx_hex":"00"}}"#,
            dummy,
        );
        assert!(is_valid_json_object(&resp), "{resp}");
        assert!(resp.contains("\"id\":7"), "{resp}");
        assert!(resp.contains("disabled on read-only"), "{resp}");

        for bad_id in ["---", "1-2", "01", "+5", "true", "[1]"] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":{bad_id},"method":"unknown_method"}}"#);
            let out = handle_jsonrpc_post_readonly(&body, dummy);
            assert!(
                is_valid_json_object(&out),
                "invalid JSON for id={bad_id}: {out}"
            );
            assert!(
                out.contains(r#""id":null"#),
                "expected null id for {bad_id}: {out}"
            );
        }
    }

    #[test]
    fn send_raw_transaction_whitelist_admits_signed_mainnet_user_rpcs_and_blocks_admin_rpcs() {
        use xcr_p2p::{rpc_key_rotation, rpc_node_update};
        use xcr_primitives::{Amount, EpochId};

        let pk = xcr_sdk::account_keypair(&[0x11; 32]).public_key();
        let addr = pk.to_address();

        let admitted = [
            NodeRpcRequest::PqPoolTransact {
                tx_bytes: vec![1, 2, 3],
            },
            NodeRpcRequest::PostSwapOffer {
                offer_bytes: vec![4, 5, 6],
            },
            NodeRpcRequest::AcceptSwapOffer {
                offer_id: Hash32::ZERO,
                taker: addr,
                taker_pubkey: pk,
                fee: Amount::ZERO,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::CancelSwapOffer {
                offer_id: Hash32::ZERO,
                maker: addr,
                maker_pubkey: pk,
                fee: Amount::ZERO,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SubmitHolderSignal {
                signal_bytes: vec![7, 8, 9],
            },
            NodeRpcRequest::RotateAccountKey(rpc_key_rotation::KeyRotationWire {
                account: addr,
                generation: 1,
                previous_pubkey: pk,
                new_pubkey: pk,
                effective_epoch: EpochId(1),
                outgoing_sig: Some(Vec::new()),
                escape: None,
                new_key_pop_sig: Vec::new(),
            }),
            NodeRpcRequest::RegisterEscapeKey(rpc_key_rotation::EscapeKeyRegistrationWire {
                tx_id: Hash32::ZERO,
                account: addr,
                pubkey: pk,
                escape_root: Hash32::ZERO,
                fee: Amount::ZERO,
                escape_signed_only: false,
                sig: Vec::new(),
            }),
            NodeRpcRequest::ReplaceEscapeKey(rpc_key_rotation::EscapeKeyReplacementWire {
                tx_id: Hash32::ZERO,
                account: addr,
                old_escape_root: Hash32::ZERO,
                new_escape_root: Hash32::ZERO,
                fee: Amount::ZERO,
                escape_sig_slot: 0,
                escape_sig: Vec::new(),
            }),
            NodeRpcRequest::CashOrCancelMeteredCheck {
                is_cancel: false,
                check_bytes: Vec::new(),
                check_id: Hash32::ZERO,
                actor_pubkey: pk,
                actual_amount: Amount::ZERO,
                reading_amount: Amount::ZERO,
                reading_sig: Vec::new(),
                actor_sig: Vec::new(),
            },
            NodeRpcRequest::SubmitEraMigrationRevival {
                tx_id: Hash32::ZERO,
                source_era: 0,
                note_position: 0,
                nullifier: Hash32::ZERO,
                archive_root: Hash32::ZERO,
                revival_proof_bytes: Vec::new(),
                new_encrypted_note: Vec::new(),
                fee: Amount::ZERO,
            },
            NodeRpcRequest::SubmitEmergencyPoolExit {
                tx_id: Hash32::ZERO,
                proof_suite_id: 3,
                era: 0,
                note_position: 0,
                nullifier: Hash32::ZERO,
                recipient: addr,
                amount: Amount::ZERO,
                fee: Amount::ZERO,
                exit_proof_bytes: Vec::new(),
            },
        ];
        for req in &admitted {
            assert!(
                is_admitted_raw_transaction(req),
                "signed Mainnet user RPC must be admitted: {req:?}"
            );
        }

        let blocked = [
            NodeRpcRequest::ShutdownDaemon,
            NodeRpcRequest::UnlockGenesisWithHeaders {
                headers: Vec::new(),
            },
            NodeRpcRequest::SeedNodeReleaseChunk(rpc_node_update::SeedNodeReleaseChunkWire {
                manifest_text: String::new(),
                target: String::new(),
                chunk_index: 0,
                total_chunks: 1,
                chunk_bytes: vec![1],
                merkle_proof: Vec::new(),
            }),
            NodeRpcRequest::SubmitLocalityBridgeCommit {
                source_zone_id: 1,
                target_zone_id: 2,
                source_epoch: EpochId(1),
                burned_on_source: Amount::ZERO,
                claimable_on_target: Amount::ZERO,
                stark_state_root: Hash32::ZERO,
                target_locator_bytes: Vec::new(),
            },
            NodeRpcRequest::WithAdminToken {
                token: [0u8; 32],
                inner: Box::new(NodeRpcRequest::ShutdownDaemon),
            },
            NodeRpcRequest::WithCookie {
                cookie: [0u8; 8],
                inner: Box::new(NodeRpcRequest::GetStatus),
            },
            NodeRpcRequest::GetStatus,
        ];
        for req in &blocked {
            assert!(
                !is_admitted_raw_transaction(req),
                "privileged admin or non-tx RPC must be strictly blocked: {req:?}"
            );
        }

        // End-to-end JSON-RPC handler rejects encoded ShutdownDaemon with -32600 without network I/O.
        let dummy: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let shutdown_hex = hex_encode(&NodeRpcRequest::ShutdownDaemon.encode());
        let resp = handle_jsonrpc_post(
            &format!(
                r#"{{"jsonrpc":"2.0","id":42,"method":"xcr_sendRawTransaction","params":{{"raw_tx_hex":"{shutdown_hex}"}}}}"#
            ),
            dummy,
        );
        assert!(is_valid_json_object(&resp), "{resp}");
        assert!(resp.contains("\"code\":-32600"), "{resp}");
        assert!(resp.contains("blocked:"), "{resp}");
    }
}
