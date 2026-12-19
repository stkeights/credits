// SPDX-License-Identifier: Apache-2.0
//! Bounded-patience local UDP RPC helper so `balance_line` never stalls for 60–150 seconds waiting
//! for an epoch seal when submitting background stealth claims or handle auto-registrations.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[allow(deprecated)]
use xcr_p2p::contract_op_id;
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, request_accepts_contract_pending,
};
use xcr_types::Hash32;

const MAX_COOKIE_RETRIES: usize = 3;

/// Heap byte buffer wiped via [`xcr_secrets::zeroize_vec`] on drop (`H5`).
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        xcr_secrets::zeroize_vec(&mut self.0);
    }
}

fn unwrap_cookie_request(req: &NodeRpcRequest) -> &NodeRpcRequest {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } => inner,
        other => other,
    }
}

fn unwrap_envelope_request(req: &NodeRpcRequest) -> &NodeRpcRequest {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            unwrap_envelope_request(inner)
        }
        other => other,
    }
}

fn expected_contract_op_id(req: &NodeRpcRequest) -> Hash32 {
    if let NodeRpcRequest::GetContractReceipt { op_id } = unwrap_envelope_request(req) {
        return *op_id;
    }
    let mut encoded = unwrap_cookie_request(req).encode();
    #[allow(deprecated)]
    let id = contract_op_id(&encoded);
    xcr_secrets::zeroize_vec(&mut encoded);
    id
}

fn zeroize_rpc_request_secrets(req: &mut NodeRpcRequest) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } => zeroize_rpc_request_secrets(inner),
        NodeRpcRequest::WithAdminToken { token, inner } => {
            xcr_secrets::zeroize_bytes(token);
            zeroize_rpc_request_secrets(inner);
        }
        NodeRpcRequest::ClaimStealthUtxo { stealth_tweak, .. } => {
            xcr_secrets::zeroize_bytes(stealth_tweak);
        }
        NodeRpcRequest::ClaimStealthUtxoV3 { claim_bytes, .. } => {
            xcr_secrets::zeroize_vec(claim_bytes);
        }
        _ => {}
    }
}

fn encode_active_into(
    base: &NodeRpcRequest,
    cookie: Option<[u8; 8]>,
    pending_receipt_op_id: Option<Hash32>,
    out: &mut Vec<u8>,
) {
    xcr_secrets::zeroize_bytes(out);
    out.clear();
    if let Some(op_id) = pending_receipt_op_id {
        let poll = NodeRpcRequest::GetContractReceipt { op_id };
        if let Some(c) = cookie {
            NodeRpcRequest::WithCookie {
                cookie: c,
                inner: Box::new(poll),
            }
            .encode_into(out);
        } else {
            poll.encode_into(out);
        }
    } else if let Some(c) = cookie {
        let mut wrapped = NodeRpcRequest::WithCookie {
            cookie: c,
            inner: Box::new(unwrap_cookie_request(base).clone()),
        };
        wrapped.encode_into(out);
        zeroize_rpc_request_secrets(&mut wrapped);
    } else {
        base.encode_into(out);
    }
}

/// Encodes the active RPC frame into `buf`, invokes `send(&buf)`, and unconditionally wipes `buf`
/// via [`xcr_secrets::zeroize_bytes`] + `clear()` immediately after transmit (even on error) so
/// `stealth_tweak` and `WithAdminToken` secrets never linger on the heap (`H5`).
pub(crate) fn encode_send_and_zeroize<F>(
    base: &NodeRpcRequest,
    cookie: Option<[u8; 8]>,
    pending_receipt_op_id: Option<Hash32>,
    buf: &mut Vec<u8>,
    send: F,
) -> io::Result<()>
where
    F: FnOnce(&[u8]) -> io::Result<()>,
{
    encode_active_into(base, cookie, pending_receipt_op_id, buf);
    let send_res = send(buf);
    xcr_secrets::zeroize_bytes(buf);
    buf.clear();
    send_res
}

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
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            "127.0.0.1:0".parse().expect("loopback ipv4 socket address")
        }
        SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("any ipv4 socket address"),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            "[::1]:0".parse().expect("loopback ipv6 socket address")
        }
        SocketAddr::V6(_) => "[::]:0".parse().expect("any ipv6 socket address"),
    };
    let attempt_timeout = max_wait.clamp(Duration::from_millis(80), Duration::from_millis(450));
    let mut ep = DatagramEndpoint::bind(local_bind, 0xc11e_0003, attempt_timeout)?;

    let may_be_pending = request_accepts_contract_pending(request);
    let orig_op_id = if may_be_pending {
        Some(expected_contract_op_id(request))
    } else {
        None
    };
    let mut payload_buf = ZeroizingBuf::with_capacity(512);

    let deadline = Instant::now() + max_wait;
    let mut pending: Option<NodeRpcResponse> = None;
    let mut pending_receipt_op_id: Option<Hash32> = None;
    let mut active_cookie: Option<[u8; 8]> = None;
    let mut need_send = true;
    let mut cookie_retries = 0usize;

    loop {
        if need_send {
            encode_send_and_zeroize(
                request,
                active_cookie,
                pending_receipt_op_id,
                &mut payload_buf.0,
                |bytes| {
                    ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, bytes)
                        .map(|_| ())
                },
            )?;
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
                    active_cookie = Some(cookie);
                    need_send = true;
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id,
                    retry_after_ms,
                } = decoded
                {
                    if !may_be_pending {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected ContractPending reply for read-only or non-contract RPC",
                        ));
                    }
                    if Some(op_id) != orig_op_id {
                        need_send = false;
                        continue;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Ok(decoded);
                    }
                    let remain = deadline.saturating_duration_since(now);
                    let wait =
                        Duration::from_millis(u64::from(retry_after_ms).clamp(25, 250)).min(remain);
                    pending = Some(decoded);
                    if wait.is_zero() {
                        return Ok(pending.expect("set above"));
                    }
                    std::thread::sleep(wait);
                    if Instant::now() >= deadline {
                        return Ok(pending.expect("set above"));
                    }
                    pending_receipt_op_id = Some(op_id);
                    active_cookie = None;
                    cookie_retries = 0;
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

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::PublicKey;
    use xcr_types::Address;

    #[test]
    fn encode_send_and_zeroize_wipes_stealth_tweak_and_admin_token_after_send_and_error() {
        let tweak = [0xA5u8; 32];
        let claim_req = NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: Address::from_bytes([0x11; 32]),
            claimant_account: Address::from_bytes([0x22; 32]),
            claimant_pubkey: PublicKey {
                scheme: xcr_sdk::ACCOUNT_SCHEME,
                merkle_root: Hash32::from_bytes([0x33; 32]),
            },
            spend_pub: [0x44; 32],
            stealth_tweak: tweak,
            claim_signature: vec![0x55; 64],
        };

        let mut buf = Vec::with_capacity(512);
        let mut saw_tweak_during_send = false;
        encode_send_and_zeroize(&claim_req, None, None, &mut buf, |wire| {
            saw_tweak_during_send = wire.windows(32).any(|w| w == tweak);
            Ok(())
        })
        .expect("ok send");
        assert!(saw_tweak_during_send, "wire payload carried stealth_tweak");
        assert!(buf.is_empty(), "payload buffer must be cleared after send");

        // Error path must ALSO zeroize and clear the buffer (test WithAdminToken + cookie wrap):
        let admin_token = [0x7Eu8; 32];
        let admin_req = NodeRpcRequest::WithAdminToken {
            token: admin_token,
            inner: Box::new(NodeRpcRequest::GetStatus),
        };
        let mut saw_token = false;
        let err = encode_send_and_zeroize(&admin_req, Some([0x12; 8]), None, &mut buf, |wire| {
            saw_token = wire.windows(32).any(|w| w == admin_token);
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated failure",
            ))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(saw_token, "wire payload carried admin token");
        assert!(
            buf.is_empty(),
            "payload buffer must be cleared even on error"
        );

        // Verify helper wipes secret fields directly on request structs too:
        let mut claim_copy = claim_req;
        zeroize_rpc_request_secrets(&mut claim_copy);
        if let NodeRpcRequest::ClaimStealthUtxo { stealth_tweak, .. } = claim_copy {
            assert_eq!(stealth_tweak, [0u8; 32]);
        }
        let mut admin_copy = admin_req;
        zeroize_rpc_request_secrets(&mut admin_copy);
        if let NodeRpcRequest::WithAdminToken { token, .. } = admin_copy {
            assert_eq!(token, [0u8; 32]);
        }
    }

    #[test]
    fn bounded_patience_rejects_spoofed_contract_pending_on_read_only_rpc() {
        let mut server = DatagramEndpoint::bind_loopback(0xc11e_00f1, Duration::from_millis(100))
            .expect("bind mock server");
        let addr = server.local_addr();
        let srv = std::thread::spawn(move || {
            if let Ok((src, pkt)) = server.recv_packet() {
                let req = NodeRpcRequest::decode(&pkt.frame.payload).expect("decode req");
                assert!(matches!(req, NodeRpcRequest::GetStatus));
                let forged = NodeRpcResponse::ContractPending {
                    op_id: expected_contract_op_id(&req),
                    retry_after_ms: 50,
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &forged.encode());
            }
        });
        let err =
            rpc_call_bounded_patience(addr, &NodeRpcRequest::GetStatus, Duration::from_secs(1))
                .expect_err("read-only GetStatus must reject ContractPending");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        srv.join().unwrap();
    }
}
