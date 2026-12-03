// SPDX-License-Identifier: Apache-2.0

//! Node RPC calls that try Desktop's own node first, with reusable connections for the poller.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse, PersistentRpcChannel, rpc_call};

/// Reusable persistent TCP RPC channels for the background poller thread, avoiding per-tick TCP handshakes.
#[derive(Default)]
pub struct PollerRpcPool {
    pub(super) primary_chan: Option<(SocketAddr, PersistentRpcChannel)>,
    pub(super) fallback_chan: Option<(SocketAddr, PersistentRpcChannel)>,
}

impl PollerRpcPool {
    pub(super) fn call_slot(
        slot: &mut Option<(SocketAddr, PersistentRpcChannel)>,
        target: SocketAddr,
        req: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        if slot.as_ref().is_some_and(|(addr, _)| *addr != target) {
            *slot = None;
        }
        if let Some((_, ch)) = slot.as_mut() {
            if let Ok(resp) = ch.call(req, timeout) {
                return Ok(resp);
            }
            *slot = None;
        }
        if target.ip().is_loopback() {
            let mut ch = PersistentRpcChannel::connect(target)?;
            let resp = ch.call(req, timeout)?;
            *slot = Some((target, ch));
            Ok(resp)
        } else {
            // Probe/execute with bounded timeout first, or reuse persistent channel once reachable:
            match PersistentRpcChannel::connect(target) {
                Ok(mut ch) => {
                    let res = ch.call(req, timeout);
                    if res.is_ok() {
                        *slot = Some((target, ch));
                    }
                    res
                }
                Err(_) => rpc_call(target, req, timeout),
            }
        }
    }

    pub fn call_prefer_primary(
        &mut self,
        primary: SocketAddr,
        fallback: SocketAddr,
        req: &NodeRpcRequest,
    ) -> io::Result<NodeRpcResponse> {
        let p_timeout = if primary.ip().is_loopback() {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(850)
        };
        match Self::call_slot(&mut self.primary_chan, primary, req, p_timeout) {
            Ok(resp) => Ok(resp),
            Err(e) if primary == fallback => Err(e),
            Err(_) => Self::call_slot(
                &mut self.fallback_chan,
                fallback,
                req,
                Duration::from_millis(900),
            ),
        }
    }
}

/// Queries `primary` first (`200ms` timeout when loopback, `850ms` otherwise) before falling back to `fallback`.
pub fn rpc_call_prefer_primary(
    primary: SocketAddr,
    fallback: SocketAddr,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    let p_timeout = if primary.ip().is_loopback() {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(850)
    };
    match rpc_call(primary, req, p_timeout) {
        Ok(resp) => Ok(resp),
        Err(e) if primary == fallback => Err(e),
        Err(_) => rpc_call(fallback, req, Duration::from_millis(900)),
    }
}

pub fn rpc_call_prefer_primary_pooled(
    pool: Option<&mut PollerRpcPool>,
    primary: SocketAddr,
    fallback: SocketAddr,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    match pool {
        Some(p) => p.call_prefer_primary(primary, fallback, req),
        None => rpc_call_prefer_primary(primary, fallback, req),
    }
}
