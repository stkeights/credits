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

//! Node RPC calls that try Desktop's own node first, with reusable connections for the poller.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_net_link::{NodeRpcRequest, NodeRpcResponse, PersistentRpcChannel, rpc_call};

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
        prefer_primary(primary, fallback, |node, target, timeout| {
            let slot = match node {
                Node::Primary => &mut self.primary_chan,
                Node::Fallback => &mut self.fallback_chan,
            };
            Self::call_slot(slot, target, req, timeout)
        })
    }
}

/// How long `primary` gets to answer when it is on this machine.
const LOOPBACK_PRIMARY_TIMEOUT: Duration = Duration::from_millis(200);
/// How long `primary` gets to answer when it is somewhere else.
const REMOTE_PRIMARY_TIMEOUT: Duration = Duration::from_millis(850);
/// How long `fallback` gets to answer.
const FALLBACK_TIMEOUT: Duration = Duration::from_millis(900);

/// Which of the two nodes a call goes to.
#[derive(Clone, Copy)]
enum Node {
    Primary,
    Fallback,
}

/// The policy every "own node first" call follows: `call` is tried on `primary` (`200ms` timeout
/// when loopback, `850ms` otherwise) and, if that fails, on `fallback` (`900ms`). When both are
/// the same node it is asked once and its error is returned.
fn prefer_primary(
    primary: SocketAddr,
    fallback: SocketAddr,
    mut call: impl FnMut(Node, SocketAddr, Duration) -> io::Result<NodeRpcResponse>,
) -> io::Result<NodeRpcResponse> {
    let p_timeout = if primary.ip().is_loopback() {
        LOOPBACK_PRIMARY_TIMEOUT
    } else {
        REMOTE_PRIMARY_TIMEOUT
    };
    match call(Node::Primary, primary, p_timeout) {
        Ok(resp) => Ok(resp),
        Err(e) if primary == fallback => Err(e),
        Err(_) => call(Node::Fallback, fallback, FALLBACK_TIMEOUT),
    }
}

/// Queries `primary` first before falling back to `fallback` ([`prefer_primary`]), opening a new
/// connection for each call.
pub fn rpc_call_prefer_primary(
    primary: SocketAddr,
    fallback: SocketAddr,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    prefer_primary(primary, fallback, |_, target, timeout| {
        rpc_call(target, req, timeout)
    })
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
