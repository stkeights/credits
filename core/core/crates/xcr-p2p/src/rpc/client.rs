// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! The RPC client: one-shot calls, a persistent channel, and retrying contract operations
//! until they are sealed.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::{ChannelTag, DatagramEndpoint};

use xcr_wire_protocol::rpc::{
    NodeRpcRequest, NodeRpcResponse, STEALTH_OUTPUTS_PER_PAGE, StealthOutputRecordV2,
    contract_op_id,
};

/// Persistent reusable UDP RPC channel avoiding per-request kernel socket `bind`/`close` syscalls
/// and matching transaction receipts by `tx.id` so late retry datagrams never cross streams.
pub struct PersistentRpcChannel {
    ep: DatagramEndpoint,
    node_addr: SocketAddr,
    payload_buf: Vec<u8>,
}

impl PersistentRpcChannel {
    pub fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        let local_bind: SocketAddr = match node_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let attempt_timeout = if node_addr.ip().is_loopback() {
            Duration::from_millis(600)
        } else {
            Duration::from_millis(1_800)
        };
        let ep = DatagramEndpoint::bind(local_bind, 0xc11e_0002, attempt_timeout)?;
        Ok(Self {
            ep,
            node_addr,
            payload_buf: Vec::with_capacity(512),
        })
    }

    pub fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let mut active_req = unwrap_cookie_request(request).clone();
        self.payload_buf.clear();
        request.encode_into(&mut self.payload_buf);
        let orig_op_id = contract_op_id(&active_req.encode());
        let started = Instant::now();
        let mut deadline = started + timeout;
        let mut pending: Option<NodeRpcResponse> = None;
        let mut need_send = true;
        let mut cookie_retries = 0usize;
        let mut first_attempt = true;
        loop {
            if !first_attempt && Instant::now() >= deadline {
                return pending.ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut));
            }
            first_attempt = false;
            if need_send {
                self.ep.send_1rtt_raw(
                    self.node_addr,
                    ChannelTag::ClientRpcRequest,
                    &self.payload_buf,
                )?;
            }
            match self.ep.recv_packet() {
                Ok((src, pkt)) => {
                    if src.port() != self.node_addr.port()
                        || (!self.node_addr.ip().is_unspecified()
                            && src.ip() != self.node_addr.ip())
                    {
                        need_send = false;
                        continue;
                    }
                    let resp_frame = pkt.frame;
                    if resp_frame.channel != ChannelTag::ClientRpcResponse {
                        need_send = false;
                        continue;
                    }
                    let Some(decoded) = NodeRpcResponse::decode(&resp_frame.payload) else {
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
                        self.payload_buf.clear();
                        wrapped.encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    if let NodeRpcResponse::ContractPending {
                        op_id,
                        retry_after_ms,
                    } = decoded
                    {
                        if op_id != orig_op_id {
                            // A late answer to an earlier request on this socket.
                            need_send = false;
                            continue;
                        }
                        // The operation waits for the next seal: ask for its result until it
                        // has run.
                        deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                        if Instant::now() >= deadline {
                            return Ok(decoded);
                        }
                        pending = Some(decoded);
                        std::thread::sleep(contract_retry_delay(retry_after_ms));
                        active_req = NodeRpcRequest::GetContractReceipt { op_id };
                        cookie_retries = 0;
                        self.payload_buf.clear();
                        active_req.encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    // Discard any late duplicate receipt from an earlier transaction on this persistent socket:
                    if let (
                        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. },
                        NodeRpcResponse::FastPayReceipt { tx_id, .. },
                    ) = (unwrap_cookie_request(request), &decoded)
                        && tx.id != *tx_id
                    {
                        need_send = false;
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
                    continue;
                }
                Err(e) => return pending.ok_or(e),
            }
        }
    }
}

/// How long a client keeps asking for the receipt of a contract operation that is waiting for
/// a seal, however short the timeout it was called with: two Mainnet epochs and some slack.
pub const CONTRACT_SEAL_PATIENCE: Duration = Duration::from_secs(150);

pub(crate) fn contract_retry_delay(retry_after_ms: u32) -> Duration {
    Duration::from_millis(u64::from(retry_after_ms).clamp(20, 1_000))
}

/// Maximum pages fetched by [`fetch_all_stealth_outputs`] (`1,024 * 32 = 32,768` global node cap, `NODE-16`).
pub const MAX_STEALTH_OUTPUT_PAGES: usize = 1_024;
const MAX_COOKIE_RETRIES: usize = 3;

fn unwrap_cookie_request(mut req: &NodeRpcRequest) -> &NodeRpcRequest {
    while let NodeRpcRequest::WithCookie { inner, .. } = req {
        req = inner;
    }
    req
}

/// Maximum distinct candidate announcements accepted per funded `one_time_address` (`NODE-03`).
pub const MAX_CANDIDATES_PER_STEALTH_ADDRESS: usize = 4;

/// Every unclaimed stealth output `node` knows, fetched a page at a time with strict page count
/// (`<= 1,024`) and strictly ascending cross-page `Address` cursor enforcement (`NODE-16`) while
/// allowing up to [`MAX_CANDIDATES_PER_STEALTH_ADDRESS`] distinct candidate announcements per
/// `Address` (`NODE-03`) so front-run garbage never hides the genuine sender's announcement.
pub fn fetch_all_stealth_outputs(
    node: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV2>> {
    let mut channel = PersistentRpcChannel::connect(node)?;
    let mut all = Vec::new();
    let mut req = NodeRpcRequest::GetStealthOutputsV2;
    let mut prev_cursor: Option<xcr_primitives::Address> = None;
    for _ in 0..MAX_STEALTH_OUTPUT_PAGES {
        let NodeRpcResponse::StealthOutputsV2 { outputs } = channel.call(&req, timeout)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected stealth output listing reply",
            ));
        };
        if outputs.len() > STEALTH_OUTPUTS_PER_PAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stealth output page exceeded STEALTH_OUTPUTS_PER_PAGE",
            ));
        }
        let page_len = outputs.len();
        let mut page_max = prev_cursor;
        let mut same_addr_run = 0usize;
        let mut run_seen: Vec<([u8; 32], u8, Vec<u8>)> = Vec::new();
        for item in outputs {
            if prev_cursor.is_some_and(|cur| item.0.0 <= cur.0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stealth output page did not advance past previous cursor",
                ));
            }
            if let Some(last) = page_max {
                if item.0.0 < last.0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stealth output listing is not in non-decreasing Address order",
                    ));
                }
                if item.0 == last {
                    same_addr_run += 1;
                    if same_addr_run > MAX_CANDIDATES_PER_STEALTH_ADDRESS
                        || run_seen
                            .iter()
                            .any(|(eph, vt, ct)| *eph == item.2 && *vt == item.3 && *ct == item.5)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "stealth output page exceeded per-address candidate bound or duplicated entry",
                        ));
                    }
                    run_seen.push((item.2, item.3, item.5.clone()));
                } else {
                    same_addr_run = 1;
                    run_seen.clear();
                    run_seen.push((item.2, item.3, item.5.clone()));
                }
            } else {
                same_addr_run = 1;
                run_seen.push((item.2, item.3, item.5.clone()));
            }
            page_max = Some(item.0);
            all.push(item);
        }
        if all.len() >= MAX_STEALTH_OUTPUT_PAGES * STEALTH_OUTPUTS_PER_PAGE {
            return Ok(all);
        }
        // Honest nodes never split a single `Address`'s `<= 4` candidates across pages, so a page
        // may have `STEALTH_OUTPUTS_PER_PAGE - 3 ..= STEALTH_OUTPUTS_PER_PAGE` items when full.
        let min_full_page =
            STEALTH_OUTPUTS_PER_PAGE.saturating_sub(MAX_CANDIDATES_PER_STEALTH_ADDRESS - 1);
        let may_have_more = page_len >= min_full_page && page_max != prev_cursor;
        match page_max.filter(|_| may_have_more) {
            Some(after) => {
                prev_cursor = Some(after);
                req = NodeRpcRequest::GetStealthOutputsAfter { after };
            }
            None => return Ok(all),
        }
    }
    Ok(all)
}

/// Sends a 1-RTT UDP RPC request to `node_addr` with automatic idempotent packet-loss retry.
pub fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let local_bind: SocketAddr = match node_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let attempt_timeout = if node_addr.ip().is_loopback() {
        timeout.min(Duration::from_millis(600))
    } else {
        timeout.min(Duration::from_millis(1_800))
    };
    let mut ep = DatagramEndpoint::bind(local_bind, 0xc11e_0001, attempt_timeout)?;
    let mut active_req = unwrap_cookie_request(request).clone();
    let mut payload = request.encode();
    let op_id = contract_op_id(&active_req.encode());
    let started = Instant::now();
    let mut deadline = started + timeout;
    let mut pending: Option<NodeRpcResponse> = None;
    let mut cookie_retries = 0usize;
    let mut first_attempt = true;
    loop {
        if !first_attempt && Instant::now() >= deadline {
            return pending.ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut));
        }
        first_attempt = false;
        ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &payload)?;
        match ep.recv_packet() {
            Ok((src, pkt)) => {
                if src.port() != node_addr.port()
                    || (!node_addr.ip().is_unspecified() && src.ip() != node_addr.ip())
                {
                    continue;
                }
                let resp_frame = pkt.frame;
                if resp_frame.channel != ChannelTag::ClientRpcResponse {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected channel tag on RPC reply",
                    ));
                }
                let decoded = NodeRpcResponse::decode(&resp_frame.payload).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "malformed RPC reply payload")
                })?;
                if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                    cookie_retries += 1;
                    if cookie_retries > MAX_COOKIE_RETRIES {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "RPC server rejected return-routability cookie repeatedly",
                        ));
                    }
                    payload = NodeRpcRequest::WithCookie {
                        cookie,
                        inner: Box::new(active_req.clone()),
                    }
                    .encode();
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id: pending_id,
                    retry_after_ms,
                } = decoded
                {
                    if pending_id != op_id {
                        continue;
                    }
                    // The operation waits for the next seal: ask for its result until it has
                    // run.
                    deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                    if Instant::now() >= deadline {
                        return Ok(decoded);
                    }
                    pending = Some(decoded);
                    std::thread::sleep(contract_retry_delay(retry_after_ms));
                    active_req = NodeRpcRequest::GetContractReceipt { op_id };
                    cookie_retries = 0;
                    payload = active_req.encode();
                    continue;
                }
                return Ok(decoded);
            }
            Err(e)
                if (e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                continue;
            }
            Err(e) => return pending.ok_or(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use xcr_crypto::STEALTH_KEM_CT_BYTES;
    use xcr_primitives::Address;

    #[test]
    fn stealth_pagination_rejects_stagnant_cursor_and_retries_cookie_node_16() {
        let mut server =
            DatagramEndpoint::bind_loopback(0x9901, Duration::from_millis(150)).unwrap();
        let server_addr = server.local_addr();

        let handle = thread::spawn(move || {
            // 1. First call arrives without cookie -> challenge with `RetryWithCookie`:
            let (src1, pkt1) = server.recv_packet().unwrap();
            let req1 = NodeRpcRequest::decode(&pkt1.frame.payload).unwrap();
            assert!(matches!(req1, NodeRpcRequest::GetStealthOutputsV2));
            let expected_cookie = [0x42u8; 8];
            let challenge = NodeRpcResponse::RetryWithCookie {
                cookie: expected_cookie,
            };
            server
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &challenge.encode())
                .unwrap();

            // 2. Client retries wrapped in `WithCookie` -> return a page whose items violate
            // strict ascending order (`[2; 32]` repeated twice) to simulate a malicious loop trap:
            let (src2, pkt2) = server.recv_packet().unwrap();
            let req2 = NodeRpcRequest::decode(&pkt2.frame.payload).unwrap();
            match req2 {
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    assert_eq!(cookie, expected_cookie);
                    assert!(matches!(*inner, NodeRpcRequest::GetStealthOutputsV2));
                }
                other => panic!("expected WithCookie retry, got {other:?}"),
            }
            let poisoned_page = vec![
                (
                    Address::from_bytes([2u8; 32]),
                    xcr_primitives::Amount::from_bits(1_000),
                    [0x11u8; 32],
                    7u8,
                    Vec::new(),
                    vec![0xaa; STEALTH_KEM_CT_BYTES],
                ),
                (
                    Address::from_bytes([1u8; 32]),
                    xcr_primitives::Amount::from_bits(2_000),
                    [0x22u8; 32],
                    8u8,
                    Vec::new(),
                    vec![0xbb; STEALTH_KEM_CT_BYTES],
                ),
            ];
            let reply = NodeRpcResponse::StealthOutputsV2 {
                outputs: poisoned_page,
            };
            server
                .send_1rtt_raw(src2, ChannelTag::ClientRpcResponse, &reply.encode())
                .unwrap();
            // Process the client's `XQR1` cookie reply so `server` resends the fragmented page:
            let _ = server.recv_packet();
        });

        let err = fetch_all_stealth_outputs(server_addr, Duration::from_millis(800))
            .expect_err("duplicate/non-ascending stealth cursor must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        handle.join().unwrap();
    }
}
