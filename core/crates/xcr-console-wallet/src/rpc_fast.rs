// SPDX-License-Identifier: Apache-2.0
//! Bounded-patience local UDP RPC helper so `balance_line` never stalls for 60–150 seconds waiting
//! for an epoch seal when submitting background stealth claims or handle auto-registrations.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, contract_op_id};

const MAX_COOKIE_RETRIES: usize = 3;

/// Submits `request` to `node_addr` over `XQ02`/`XCR1` UDP framing, handling return-routability
/// cookies and polling `GetContractReceipt` up to `max_wait` instead of clamping to
/// `CONTRACT_SEAL_PATIENCE` (150s).
///
/// If the node queues the operation for the next epoch seal and it has not sealed within
/// `max_wait`, returns `Ok(NodeRpcResponse::ContractPending { .. })` immediately.
pub(crate) fn rpc_call_bounded_patience(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    max_wait: Duration,
) -> io::Result<NodeRpcResponse> {
    let local_bind: SocketAddr = match node_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0"
            .parse()
            .expect("loopback ipv4 socket address"),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("any ipv4 socket address"),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            "[::1]:0".parse().expect("loopback ipv6 socket address")
        }
        SocketAddr::V6(_) => "[::]:0".parse().expect("any ipv6 socket address"),
    };
    let attempt_timeout = max_wait.clamp(Duration::from_millis(80), Duration::from_millis(450));
    let mut ep = DatagramEndpoint::bind(local_bind, 0xc11e_0003, attempt_timeout)?;

    let mut active_req = request.clone();
    let orig_op_id = contract_op_id(&active_req.encode());
    let mut payload_buf = Vec::with_capacity(512);
    active_req.encode_into(&mut payload_buf);

    let deadline = Instant::now() + max_wait;
    let mut pending: Option<NodeRpcResponse> = None;
    let mut need_send = true;
    let mut cookie_retries = 0usize;

    loop {
        if need_send {
            ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &payload_buf)?;
        }
        match ep.recv_packet() {
            Ok((src, pkt)) => {
                if src.port() != node_addr.port()
                    || (!node_addr.ip().is_unspecified() && src.ip() != node_addr.ip())
                {
                    need_send = false;
                    continue;
                }
                if pkt.frame.channel != ChannelTag::ClientRpcResponse {
                    need_send = false;
                    continue;
                }
                let Some(decoded) = NodeRpcResponse::decode(&pkt.frame.payload) else {
                    need_send = false;
                    continue;
                };
                if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                    cookie_retries += 1;
                    if cookie_retries > MAX_COOKIE_RETRIES {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "RPC server rejected return-routability cookie repeatedly",
                        ));
                    }
                    let wrapped = NodeRpcRequest::WithCookie {
                        cookie,
                        inner: Box::new(active_req.clone()),
                    };
                    payload_buf.clear();
                    wrapped.encode_into(&mut payload_buf);
                    need_send = true;
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id,
                    retry_after_ms,
                } = decoded
                {
                    if op_id != orig_op_id {
                        need_send = false;
                        continue;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(decoded);
                    }
                    let remain = deadline.saturating_duration_since(now);
                    let wait = Duration::from_millis(u64::from(retry_after_ms).clamp(25, 250))
                        .min(remain);
                    pending = Some(decoded);
                    if wait.is_zero() {
                        return Ok(pending.expect("set above"));
                    }
                    std::thread::sleep(wait);
                    if Instant::now() >= deadline {
                        return Ok(pending.expect("set above"));
                    }
                    active_req = NodeRpcRequest::GetContractReceipt { op_id };
                    cookie_retries = 0;
                    payload_buf.clear();
                    active_req.encode_into(&mut payload_buf);
                    need_send = true;
                    continue;
                }
                return Ok(decoded);
            }
            Err(e)
                if (e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                need_send = true;
            }
            Err(e) => return pending.ok_or(e),
        }
    }
}
