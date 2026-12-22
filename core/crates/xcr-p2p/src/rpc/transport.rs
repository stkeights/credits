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

//! Cohesive UDP RPC transport (`RpcTransport`) unifying persistent channels, bounded-patience
//! background calls, ordered multi-endpoint failover with exponential dead-peer backoff, live
//! zero-UI progress observer callbacks, and automatic drop-zeroization of sensitive wire buffers.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_primitives::Hash32;
use xcr_secrets::ZeroizingBytes;
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::rpc::client::{
    PersistentRpcChannel, contains_admin_token, encode_active_into_zeroizing,
    zeroize_rpc_request_secrets,
};

/// Default base backoff (`2 s`) after an endpoint fails before prioritizing it again.
pub const DEFAULT_DEAD_PEER_BASE_BACKOFF: Duration = Duration::from_secs(2);
/// Default ceiling (`30 s`) on exponential dead-peer backoff across repeated failures.
pub const DEFAULT_DEAD_PEER_MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Default bounded per-attempt timeout floor (`80 ms`) for [`ContractWaitPolicy::bounded`].
const BOUNDED_MIN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(80);
/// Default bounded per-attempt timeout ceiling (`450 ms`) for [`ContractWaitPolicy::bounded`].
const BOUNDED_MAX_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(450);

/// Policy governing how [`RpcTransport`] waits when a node responds with
/// [`NodeRpcResponse::ContractPending`] for a contract-mutating RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractWaitPolicy {
    /// Return `Ok(NodeRpcResponse::ContractPending { .. })` immediately upon the first pending
    /// acknowledgement without polling `GetContractReceipt`. Uses `timeout` for the initial
    /// submit round-trip.
    FireAndForget { timeout: Duration },
    /// Poll `GetContractReceipt` up to `total_deadline`, clamping each UDP socket receive slice
    /// to `per_attempt_timeout`. Returns `Ok(ContractPending)` cleanly when `total_deadline`
    /// elapses rather than blocking for [`crate::CONTRACT_SEAL_PATIENCE`].
    BoundedPatience {
        per_attempt_timeout: Duration,
        total_deadline: Duration,
    },
    /// Poll `GetContractReceipt` until sealed or `deadline.max(CONTRACT_SEAL_PATIENCE)` elapses
    /// with clamped exponential backoff and jitter.
    FullConfirm { deadline: Duration },
}

impl ContractWaitPolicy {
    /// Returns a [`Self::FireAndForget`] policy using `timeout` for the initial submission.
    #[inline]
    #[must_use]
    pub const fn fire_and_forget(timeout: Duration) -> Self {
        Self::FireAndForget { timeout }
    }

    /// Returns a [`Self::BoundedPatience`] policy matching fast UI/background patience ceilings.
    #[inline]
    #[must_use]
    pub fn bounded(max_wait: Duration) -> Self {
        let clamped = max_wait.clamp(BOUNDED_MIN_ATTEMPT_TIMEOUT, BOUNDED_MAX_ATTEMPT_TIMEOUT);
        Self::BoundedPatience {
            per_attempt_timeout: clamped.min(max_wait.max(Duration::from_millis(1))),
            total_deadline: max_wait,
        }
    }

    /// Returns a [`Self::FullConfirm`] policy with the caller's base `deadline`.
    #[inline]
    #[must_use]
    pub const fn full_confirm(deadline: Duration) -> Self {
        Self::FullConfirm { deadline }
    }

    /// Initial wall-clock timeout before any `ContractPending` extension.
    #[inline]
    #[must_use]
    pub const fn initial_timeout(self) -> Duration {
        match self {
            Self::FireAndForget { timeout } => timeout,
            Self::BoundedPatience { total_deadline, .. } => total_deadline,
            Self::FullConfirm { deadline } => deadline,
        }
    }
}

/// Progress, retry, failover, and latency events emitted by [`RpcTransport`] to an [`RpcObserver`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpcEvent<'a> {
    /// Starting an RPC call attempt against `endpoint` (`attempt` starts at `1`).
    AttemptStarted { endpoint: SocketAddr, attempt: u32 },
    /// `endpoint` issued a stateless `RetryWithCookie` return-routability challenge.
    CookieChallenge { endpoint: SocketAddr, retry: usize },
    /// `endpoint` queued the contract op (`op_id`) awaiting the next epoch seal.
    ContractPending {
        endpoint: SocketAddr,
        op_id: Hash32,
        attempt: u32,
        retry_after_ms: u32,
        elapsed: Duration,
    },
    /// `endpoint` failed this call (transport will record dead-peer backoff and try next peer).
    EndpointFailed {
        endpoint: SocketAddr,
        error: &'a str,
        elapsed: Duration,
    },
    /// `endpoint` returned a decoded [`NodeRpcResponse`] (including `ContractPending` under
    /// `FireAndForget` / `BoundedPatience`).
    Succeeded {
        endpoint: SocketAddr,
        elapsed: Duration,
    },
}

/// Optional zero-UI observer callback for live RPC progress, failover, and latency telemetry.
pub trait RpcObserver {
    fn on_event(&mut self, event: RpcEvent<'_>);
}

/// Silent no-op [`RpcObserver`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopRpcObserver;

impl RpcObserver for NoopRpcObserver {
    #[inline]
    fn on_event(&mut self, _event: RpcEvent<'_>) {}
}

/// Closure adapter turning any `FnMut(RpcEvent<'_>)` into an [`RpcObserver`].
pub struct FnRpcObserver<F>(pub F);

impl<F: FnMut(RpcEvent<'_>)> RpcObserver for FnRpcObserver<F> {
    #[inline]
    fn on_event(&mut self, event: RpcEvent<'_>) {
        (self.0)(event);
    }
}

/// Encodes `base` (optionally wrapped in `WithCookie` or polling `GetContractReceipt`) into a
/// [`ZeroizingBytes`] buffer, invokes `send(&buf)`, and unconditionally wipes and clears `buf`
/// immediately after transmit (even when `send` returns an error) so sensitive fields such as
/// `stealth_tweak`, `WithAdminToken`, and HTLC preimages never linger on the heap.
pub fn encode_send_and_zeroize<F>(
    base: &NodeRpcRequest,
    cookie: Option<[u8; 8]>,
    pending_receipt_op_id: Option<Hash32>,
    buf: &mut ZeroizingBytes,
    send: F,
) -> io::Result<()>
where
    F: FnOnce(&[u8]) -> io::Result<()>,
{
    encode_active_into_zeroizing(base, cookie, pending_receipt_op_id, buf);
    let send_res = send(buf.as_slice());
    buf.clear();
    send_res
}

/// Wipes sensitive secret fields inside a temporary owned [`NodeRpcRequest`] in place using
/// volatile zeroization (`xcr_secrets::zeroize_bytes` / `zeroize_vec`).
pub fn zeroize_request_secrets(req: &mut NodeRpcRequest) {
    zeroize_rpc_request_secrets(req);
}

struct EndpointState {
    addr: SocketAddr,
    channel: Option<PersistentRpcChannel>,
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

/// Unified, zero-UI UDP RPC transport providing:
/// - Configurable [`ContractWaitPolicy`] (`FireAndForget`, `BoundedPatience`, `FullConfirm`),
/// - Ordered multi-endpoint failover with exponential dead-peer backoff,
/// - Persistent per-endpoint UDP sockets avoiding per-call bind/close syscalls,
/// - Optional [`RpcObserver`] hooks for live UI/CLI progress & latency reporting, and
/// - Automatic drop-zeroization (`xcr_secrets::ZeroizingBytes`) of sensitive wire buffers.
pub struct RpcTransport {
    endpoints: Vec<EndpointState>,
    policy: ContractWaitPolicy,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl RpcTransport {
    /// Builds a transport over an ordered priority list of RPC endpoints using `policy`.
    /// Canonicalizes IPv4-mapped IPv6 addresses, ignores port `0` / unspecified addresses, and
    /// deduplicates while preserving caller order.
    #[must_use]
    pub fn new(
        endpoints: impl IntoIterator<Item = SocketAddr>,
        policy: ContractWaitPolicy,
    ) -> Self {
        let mut list = Vec::new();
        for raw in endpoints {
            let addr = crate::canonical_peer_addr(raw);
            if addr.port() == 0 || addr.ip().is_unspecified() {
                continue;
            }
            if !list.iter().any(|e: &EndpointState| e.addr == addr) {
                list.push(EndpointState {
                    addr,
                    channel: None,
                    consecutive_failures: 0,
                    backoff_until: None,
                });
            }
        }
        Self {
            endpoints: list,
            policy,
            base_backoff: DEFAULT_DEAD_PEER_BASE_BACKOFF,
            max_backoff: DEFAULT_DEAD_PEER_MAX_BACKOFF,
        }
    }

    /// Builds a single-endpoint [`RpcTransport`].
    #[must_use]
    pub fn single(endpoint: SocketAddr, policy: ContractWaitPolicy) -> Self {
        Self::new([endpoint], policy)
    }

    /// Configures exponential dead-peer backoff bounds (`base` doubled per consecutive failure up
    /// to `max`). Passing `Duration::ZERO` disables backoff skipping.
    #[must_use]
    pub fn with_dead_peer_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.base_backoff = base;
        self.max_backoff = max.max(base);
        self
    }

    /// Returns the active default [`ContractWaitPolicy`].
    #[inline]
    #[must_use]
    pub const fn policy(&self) -> ContractWaitPolicy {
        self.policy
    }

    /// Updates the default [`ContractWaitPolicy`].
    #[inline]
    pub fn set_policy(&mut self, policy: ContractWaitPolicy) {
        self.policy = policy;
    }

    /// Returns configured canonical endpoints in priority order.
    #[must_use]
    pub fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.iter().map(|e| e.addr).collect()
    }

    /// Replaces the ordered endpoint list while preserving open persistent channels and dead-peer
    /// backoff state for endpoints that remain in the list.
    pub fn set_endpoints(&mut self, endpoints: impl IntoIterator<Item = SocketAddr>) {
        let mut old = std::mem::take(&mut self.endpoints);
        let mut next = Vec::new();
        for raw in endpoints {
            let addr = crate::canonical_peer_addr(raw);
            if addr.port() == 0 || addr.ip().is_unspecified() {
                continue;
            }
            if next.iter().any(|e: &EndpointState| e.addr == addr) {
                continue;
            }
            if let Some(pos) = old.iter().position(|e| e.addr == addr) {
                next.push(old.swap_remove(pos));
            } else {
                next.push(EndpointState {
                    addr,
                    channel: None,
                    consecutive_failures: 0,
                    backoff_until: None,
                });
            }
        }
        self.endpoints = next;
    }

    /// Clears dead-peer backoff state for `endpoint`.
    pub fn clear_backoff(&mut self, endpoint: SocketAddr) {
        let addr = crate::canonical_peer_addr(endpoint);
        if let Some(ep) = self.endpoints.iter_mut().find(|e| e.addr == addr) {
            ep.consecutive_failures = 0;
            ep.backoff_until = None;
        }
    }

    /// Returns `true` iff `endpoint` is currently in dead-peer backoff as of `now`.
    #[must_use]
    pub fn is_endpoint_in_backoff(&self, endpoint: SocketAddr, now: Instant) -> bool {
        let addr = crate::canonical_peer_addr(endpoint);
        self.endpoints
            .iter()
            .find(|e| e.addr == addr)
            .and_then(|e| e.backoff_until)
            .is_some_and(|until| now < until)
    }

    /// Executes `request` using the transport's configured [`ContractWaitPolicy`] and ordered
    /// multi-endpoint failover.
    pub fn call(&mut self, request: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let mut noop = NoopRpcObserver;
        self.call_with_policy_and_observer(request, self.policy, &mut noop)
    }

    /// Executes `request` overriding the default [`ContractWaitPolicy`] for this call.
    pub fn call_with_policy(
        &mut self,
        request: &NodeRpcRequest,
        policy: ContractWaitPolicy,
    ) -> io::Result<NodeRpcResponse> {
        let mut noop = NoopRpcObserver;
        self.call_with_policy_and_observer(request, policy, &mut noop)
    }

    /// Executes `request` reporting live progress, retry, failover, and latency events to `observer`.
    pub fn call_with_observer<O: RpcObserver>(
        &mut self,
        request: &NodeRpcRequest,
        observer: &mut O,
    ) -> io::Result<NodeRpcResponse> {
        self.call_with_policy_and_observer(request, self.policy, observer)
    }

    /// Executes `request` with explicit `policy` and `observer` across ordered endpoints with
    /// exponential dead-peer backoff.
    pub fn call_with_policy_and_observer<O: RpcObserver>(
        &mut self,
        request: &NodeRpcRequest,
        policy: ContractWaitPolicy,
        observer: &mut O,
    ) -> io::Result<NodeRpcResponse> {
        if self.endpoints.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no RPC endpoints configured",
            ));
        }

        let has_admin_token = contains_admin_token(request);
        let now = Instant::now();
        let mut healthy: Vec<usize> = Vec::with_capacity(self.endpoints.len());
        let mut backed_off: Vec<(Instant, usize)> = Vec::new();
        for (idx, ep) in self.endpoints.iter().enumerate() {
            if let Some(until) = ep.backoff_until
                && now < until
            {
                backed_off.push((until, idx));
            } else {
                healthy.push(idx);
            }
        }
        backed_off.sort_by_key(|&(until, _)| until);
        let order: Vec<usize> = healthy
            .into_iter()
            .chain(backed_off.into_iter().map(|(_, idx)| idx))
            .collect();

        let mut last_err: Option<io::Error> = None;
        for (attempt_idx, ep_idx) in order.into_iter().enumerate() {
            let addr = self.endpoints[ep_idx].addr;
            if has_admin_token && !xcr_net_socket::is_loopback_addr(addr) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to transmit WithAdminToken over non-loopback UDP address",
                ));
            }

            let attempt_started = Instant::now();
            observer.on_event(RpcEvent::AttemptStarted {
                endpoint: addr,
                attempt: (attempt_idx as u32).saturating_add(1),
            });

            if self.endpoints[ep_idx].channel.is_none() {
                match PersistentRpcChannel::connect(addr) {
                    Ok(ch) => self.endpoints[ep_idx].channel = Some(ch),
                    Err(e) => {
                        let msg = e.to_string();
                        self.record_endpoint_failure(ep_idx, Instant::now());
                        observer.on_event(RpcEvent::EndpointFailed {
                            endpoint: addr,
                            error: &msg,
                            elapsed: attempt_started.elapsed(),
                        });
                        last_err = Some(e);
                        continue;
                    }
                }
            }

            let result = self.endpoints[ep_idx]
                .channel
                .as_mut()
                .expect("channel initialized above")
                .call_with_policy_and_observer(request, policy, observer);

            match result {
                Ok(resp) => {
                    self.endpoints[ep_idx].consecutive_failures = 0;
                    self.endpoints[ep_idx].backoff_until = None;
                    observer.on_event(RpcEvent::Succeeded {
                        endpoint: addr,
                        elapsed: attempt_started.elapsed(),
                    });
                    return Ok(resp);
                }
                Err(e) => {
                    let msg = e.to_string();
                    if matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::InvalidData
                    ) {
                        self.endpoints[ep_idx].channel = None;
                    }
                    self.record_endpoint_failure(ep_idx, Instant::now());
                    observer.on_event(RpcEvent::EndpointFailed {
                        endpoint: addr,
                        error: &msg,
                        elapsed: attempt_started.elapsed(),
                    });
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::from(io::ErrorKind::TimedOut)))
    }

    fn record_endpoint_failure(&mut self, ep_idx: usize, now: Instant) {
        let ep = &mut self.endpoints[ep_idx];
        ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
        if self.base_backoff.is_zero() {
            ep.backoff_until = None;
            return;
        }
        let shift = ep.consecutive_failures.saturating_sub(1).min(6);
        let factor = 1u32 << shift;
        let delay = self
            .base_backoff
            .saturating_mul(factor)
            .min(self.max_backoff);
        ep.backoff_until = Some(now + delay);
    }
}

/// Submits `request` to `node_addr` using [`ContractWaitPolicy::bounded`] (`max_wait`) over a
/// drop-zeroizing UDP RPC transport, returning `Ok(NodeRpcResponse::ContractPending { .. })`
/// promptly if a contract operation has not sealed within `max_wait` (never stalling for
/// `CONTRACT_SEAL_PATIENCE`).
pub fn rpc_call_bounded_patience(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    max_wait: Duration,
) -> io::Result<NodeRpcResponse> {
    let mut transport = RpcTransport::single(node_addr, ContractWaitPolicy::bounded(max_wait));
    transport.call(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::client::{expected_contract_op_id, request_accepts_contract_pending};
    use crate::{ChannelTag, DatagramEndpoint};
    use std::net::UdpSocket;
    use std::sync::mpsc;
    use std::thread;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, EpochId};

    #[test]
    fn rpc_transport_fire_and_forget_and_bounded_patience_policies() {
        let mut server =
            DatagramEndpoint::bind_loopback(0xc201, Duration::from_millis(300)).unwrap();
        let addr = server.local_addr();
        let write_req = NodeRpcRequest::RefundHtlc {
            escrow_id: Hash32([0x42; 32]),
        };
        let op_id = expected_contract_op_id(&write_req);

        let srv = thread::spawn(move || {
            // 1. FireAndForget: returns ContractPending immediately; server receives ONLY 1 packet.
            let (src1, pkt1) = server.recv_packet().unwrap();
            assert!(matches!(
                NodeRpcRequest::decode(&pkt1.frame.payload),
                Some(NodeRpcRequest::RefundHtlc { .. })
            ));
            let pending = NodeRpcResponse::ContractPending {
                op_id,
                retry_after_ms: 50,
            };
            server
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &pending.encode())
                .unwrap();

            // 2. BoundedPatience: returns ContractPending for initial submit AND for any polls
            //    within max_wait; client must return Ok(ContractPending) promptly without 150s stall.
            let deadline = Instant::now() + Duration::from_millis(250);
            while Instant::now() < deadline {
                if let Ok((src, _)) = server.recv_packet() {
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &pending.encode());
                }
            }
        });

        let mut transport = RpcTransport::single(
            addr,
            ContractWaitPolicy::fire_and_forget(Duration::from_secs(1)),
        );
        let mut events = Vec::new();
        let mut obs = FnRpcObserver(|ev: RpcEvent<'_>| events.push(format!("{ev:?}")));
        let t0 = Instant::now();
        let resp1 = transport
            .call_with_observer(&write_req, &mut obs)
            .expect("FireAndForget returns ContractPending cleanly");
        assert!(matches!(resp1, NodeRpcResponse::ContractPending { .. }));
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(events.iter().any(|e| e.starts_with("AttemptStarted")));
        assert!(events.iter().any(|e| e.starts_with("ContractPending")));
        assert!(events.iter().any(|e| e.starts_with("Succeeded")));

        let t1 = Instant::now();
        let resp2 = rpc_call_bounded_patience(addr, &write_req, Duration::from_millis(120))
            .expect("BoundedPatience returns ContractPending after max_wait");
        assert!(matches!(resp2, NodeRpcResponse::ContractPending { .. }));
        assert!(
            t1.elapsed() < Duration::from_millis(600),
            "BoundedPatience must NOT stall for 150s, elapsed {:?}",
            t1.elapsed()
        );
        srv.join().unwrap();
    }

    #[test]
    fn rpc_transport_multi_endpoint_failover_and_dead_peer_backoff() {
        // Endpoint 1: silent blackhole socket (always times out).
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();

        // Endpoint 2: live healthy server answering GetFeeMarket4D with FeeMarket4DInfo!
        let mut live = DatagramEndpoint::bind_loopback(0xc202, Duration::from_millis(400)).unwrap();
        let live_addr = live.local_addr();
        let (rx_tx, rx_rx) = mpsc::channel::<usize>();

        let srv = thread::spawn(move || {
            let mut served = 0usize;
            for _ in 0..2 {
                let (src, pkt) = live.recv_packet().unwrap();
                assert!(matches!(
                    NodeRpcRequest::decode(&pkt.frame.payload),
                    Some(NodeRpcRequest::GetFeeMarket4D { .. })
                ));
                served += 1;
                let info = NodeRpcResponse::FeeMarket4DInfo {
                    epoch: EpochId(7),
                    compute_price_bits: 10,
                    bandwidth_price_bits: 20,
                    state_growth_price_bits: 30,
                    verify_price_bits: 40,
                    state_bond_per_byte_bits: 5,
                    locked_bond_bits: 100,
                };
                live.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &info.encode())
                    .unwrap();
            }
            let _ = rx_tx.send(served);
        });

        let mut transport = RpcTransport::new(
            [dead_addr, live_addr],
            ContractWaitPolicy::bounded(Duration::from_millis(90)),
        )
        .with_dead_peer_backoff(Duration::from_secs(5), Duration::from_secs(30));

        let req = NodeRpcRequest::GetFeeMarket4D {
            account: None,
            object_id: None,
        };

        // Call 1: tries dead_addr -> fails over to live_addr -> puts dead_addr in backoff!
        let mut attempted_first = Vec::new();
        let mut failed_first = Vec::new();
        let mut obs1 = FnRpcObserver(|ev: RpcEvent<'_>| match ev {
            RpcEvent::AttemptStarted { endpoint, .. } => attempted_first.push(endpoint),
            RpcEvent::EndpointFailed { endpoint, .. } => failed_first.push(endpoint),
            _ => {}
        });
        let r1 = transport.call_with_observer(&req, &mut obs1).unwrap();
        assert!(matches!(
            r1,
            NodeRpcResponse::FeeMarket4DInfo {
                epoch: EpochId(7),
                ..
            }
        ));
        assert_eq!(attempted_first, vec![dead_addr, live_addr]);
        assert_eq!(failed_first, vec![dead_addr]);
        assert!(transport.is_endpoint_in_backoff(dead_addr, Instant::now()));
        assert!(!transport.is_endpoint_in_backoff(live_addr, Instant::now()));

        // Call 2: dead_addr is in backoff -> skips dead_addr and hits live_addr IMMEDIATELY!
        let mut attempted_second = Vec::new();
        let mut obs2 = FnRpcObserver(|ev: RpcEvent<'_>| {
            if let RpcEvent::AttemptStarted { endpoint, .. } = ev {
                attempted_second.push(endpoint);
            }
        });
        let r2 = transport.call_with_observer(&req, &mut obs2).unwrap();
        assert!(matches!(r2, NodeRpcResponse::FeeMarket4DInfo { .. }));
        assert_eq!(
            attempted_second,
            vec![live_addr],
            "backed-off dead peer must be skipped in favor of healthy peer"
        );
        assert_eq!(rx_rx.recv_timeout(Duration::from_secs(1)).unwrap(), 2);
        srv.join().unwrap();
    }

    #[test]
    fn rpc_transport_zeroizes_sensitive_wire_buffers_and_request_secrets() {
        let tweak = [0xA5u8; 32];
        let claim_req = NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: Address::from_bytes([0x11; 32]),
            claimant_account: Address::from_bytes([0x22; 32]),
            claimant_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x33; 32]),
            },
            spend_pub: [0x44; 32],
            stealth_tweak: tweak,
            claim_signature: vec![0x55; 64],
        };

        let mut buf = ZeroizingBytes::with_capacity(512);
        let mut saw_tweak = false;
        encode_send_and_zeroize(&claim_req, None, None, &mut buf, |wire| {
            saw_tweak = wire.windows(32).any(|w| w == tweak);
            Ok(())
        })
        .expect("ok send");
        assert!(saw_tweak);
        assert!(buf.is_empty());

        // Error path must ALSO zeroize and clear the ZeroizingBytes buffer!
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
        assert!(saw_token);
        assert!(buf.is_empty());

        let mut claim_copy = claim_req;
        zeroize_request_secrets(&mut claim_copy);
        if let NodeRpcRequest::ClaimStealthUtxo {
            stealth_tweak,
            claim_signature,
            ..
        } = claim_copy
        {
            assert_eq!(stealth_tweak, [0u8; 32]);
            assert!(claim_signature.is_empty());
        }

        let mut spv_req = NodeRpcRequest::ClaimHtlcBtcSpv {
            escrow_id: Hash32::ZERO,
            preimage: [0xEE; 32],
            witness_bytes: vec![0xAB; 32],
            expected_prev_block_hash_le: None,
            raw_btc_tx: vec![0xCD; 64],
        };
        zeroize_request_secrets(&mut spv_req);
        if let NodeRpcRequest::ClaimHtlcBtcSpv {
            preimage,
            witness_bytes,
            raw_btc_tx,
            ..
        } = spv_req
        {
            assert_eq!(preimage, [0u8; 32]);
            assert!(witness_bytes.is_empty());
            assert!(raw_btc_tx.is_empty());
        }
    }

    #[test]
    fn stage2_and_sponsored_rpc_variants_contract_pending_classification() {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::ZERO,
        };
        let addr = Address::from_bytes([1; 32]);
        let contract_writes = [
            NodeRpcRequest::SubmitConsensusTx {
                tx_bytes: vec![1u8],
            },
            NodeRpcRequest::PoolLiquidityWithCurve {
                is_remove: false,
                tx_id: Hash32::ZERO,
                provider: addr,
                provider_pubkey: pk,
                asset_id: Hash32::ZERO,
                xcr_amount: Amount::ZERO,
                asset_units_or_lp_shares: 1,
                curve_kind: 1,
                stableswap_amp: 100,
                fee: Amount::ZERO,
                salt: [0u8; 16],
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SwapStableSwap {
                tx_id: Hash32::ZERO,
                trader: addr,
                trader_pubkey: pk,
                pool_key: Hash32::ZERO,
                is_buy_asset: true,
                amount_in: 10,
                min_out: 1,
                fee: Amount::ZERO,
                salt: [0u8; 16],
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SubmitBatchAuctionCommit {
                commit_id: Hash32::ZERO,
                owner: addr,
                owner_pubkey: pk,
                asset_id: Hash32::ZERO,
                commit_wave: 1,
                ciphertext_hash: Hash32::ZERO,
                bond_fee: Amount::ZERO,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::RevealBatchAuctionOrder {
                commit_id: Hash32::ZERO,
                asset_id: Hash32::ZERO,
                auction_id: Hash32::ZERO,
                reveal_wave: 2,
                order_bytes: vec![0u8; 105],
                salt: [0u8; 32],
            },
            NodeRpcRequest::ClearBatchAuction {
                asset_id: Hash32::ZERO,
                auction_id: Hash32::ZERO,
                orders: vec![vec![0u8; 105]],
            },
            NodeRpcRequest::SubmitAtomicOpBundle {
                bundle_bytes: vec![1u8],
                sender_pubkey: pk,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::UpsertAgentQuotaPolicy {
                tx_id: Hash32::ZERO,
                owner: addr,
                owner_pubkey: pk,
                policy_bytes: vec![1u8],
                fee: Amount::ZERO,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::ExecuteAgentQuotaSpend {
                tx_id: Hash32::ZERO,
                owner: addr,
                agent_pubkey: pk,
                recipient: addr,
                amount: Amount::ZERO,
                fee: Amount::ZERO,
                epoch: 0,
                salt: [0u8; 16],
                agent_signature_bytes: Vec::new(),
            },
            NodeRpcRequest::ClaimDtnOfflineVoucher {
                voucher_bytes: vec![1u8],
                hop_count: 1,
            },
            NodeRpcRequest::ClaimHtlcBtcSpv {
                escrow_id: Hash32::ZERO,
                preimage: [0u8; 32],
                witness_bytes: vec![1u8],
                expected_prev_block_hash_le: None,
                raw_btc_tx: Vec::new(),
            },
            NodeRpcRequest::RegisterMultisigEscapePolicy {
                account: addr,
                presented_pubkey: pk,
                policy_bytes: vec![1u8],
                fee: Amount::ZERO,
                multisig_sig_bytes: Vec::new(),
            },
            NodeRpcRequest::RotateMultisigWithEscape {
                account: addr,
                previous_pubkey: pk,
                new_pubkey: pk,
                generation: 1,
                effective_epoch: EpochId(1),
                policy_bytes: vec![1u8],
                escape_shares_bytes: vec![1u8],
                new_key_pop_sig: Vec::new(),
            },
            NodeRpcRequest::ClaimCrossShardReceipt {
                dest_shard: 0,
                receipt_bytes: vec![1u8],
                proof_bytes: vec![1u8],
                expected_source_outbound_root: Hash32::ZERO,
            },
            NodeRpcRequest::RegisterExtensionRollup {
                entry_bytes: vec![1u8],
                owner_pubkey: pk,
                fee: Amount::ZERO,
                signature_bytes: Vec::new(),
            },
            NodeRpcRequest::SubmitExtensionBatchWithDa {
                submission_bytes: vec![1u8],
                da_commitment_bytes: Vec::new(),
                matrix_k: None,
                da_samples_bytes: Vec::new(),
            },
            NodeRpcRequest::ReviveArchivedAccount {
                tx_id: Hash32::ZERO,
                archive_root: Hash32::ZERO,
                leaf_bytes: vec![1u8],
                inclusion_proof_bytes: vec![1u8],
                key_bundle_bytes: Vec::new(),
                auth_signature_bytes: Vec::new(),
                fee: Amount::ZERO,
            },
            NodeRpcRequest::SponsoredRegisterAccount {
                address: addr,
                public_key: pk,
                grant_from_miner: Amount::ZERO,
                daily_limit: Amount::ZERO,
                signature: Vec::new(),
                sponsor_voucher_bytes: vec![1u8],
            },
            NodeRpcRequest::SponsoredRegisterOrTransferHandle {
                is_transfer: false,
                tx_id: Hash32::ZERO,
                normalized_name: "alice".to_owned(),
                actor: addr,
                actor_pubkey: pk,
                target_owner: addr,
                stealth_uri: String::new(),
                fee: Amount::ZERO,
                salt: [0u8; 16],
                signature_bytes: Vec::new(),
                sponsor_voucher_bytes: vec![1u8],
            },
        ];
        for req in &contract_writes {
            assert!(
                request_accepts_contract_pending(req),
                "mutating contract RPC must accept ContractPending: {req:?}"
            );
        }

        // Read-only GetFeeMarket4D MUST NEVER accept ContractPending!
        let read_only = NodeRpcRequest::GetFeeMarket4D {
            account: Some(addr),
            object_id: Some(Hash32::ZERO),
        };
        assert!(!request_accepts_contract_pending(&read_only));
    }
}
