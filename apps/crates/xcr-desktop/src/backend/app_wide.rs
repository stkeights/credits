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

//! What a decoy session can change for the whole app, not only for its wallet: the miner's
//! threads, the GPU boost, the background nodes (which run and which wallet they earn for) and
//! the lists of nodes. [`AppWide`] is kept when the decoy opens and put back when it locks.
//!
//! Why not keep the decoy from changing them? Someone holding the computer can watch it: the
//! fans, the task manager, a node that stops. A switch that changes nothing would tell them this
//! wallet is not the real one. So in the decoy every switch does what it does in a real wallet,
//! for as long as the decoy is open; and the real wallet finds everything exactly as it left
//! it, with nothing for its owner to notice or put right by hand.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xcr_crypto::PublicKey;
use xcr_net_link::PeerBook;
use xcr_node::{
    current_ponc_miner_threads, is_gpu_zk_boost_enabled, set_gpu_zk_boost_enabled,
    set_ponc_miner_threads,
};

use super::node_supervisor::{
    ensure_node_running, node_alive, running_rewards, stop_node_if_running,
};
use super::wallet_route::{peer_books, put_back_peer_books};

/// The app-wide state a decoy session may change, as it was when the session opened.
pub(crate) struct AppWide {
    threads: usize,
    gpu: bool,
    /// The key each network's node earned for (practice, mainnet), or `None` if it wasn't running.
    nodes: [Option<PublicKey>; 2],
    peers: [PeerBook; 2],
}

/// The app-wide state now.
pub(crate) fn app_wide_now() -> AppWide {
    AppWide {
        threads: current_ponc_miner_threads(),
        gpu: is_gpu_zk_boost_enabled(),
        nodes: running_rewards(),
        peers: peer_books(),
    }
}

/// What to do with one network's node to put it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NodeStep {
    Keep,
    Stop,
    Start(PublicKey),
    /// Running, but earning for another wallet (the decoy): stop it and start the real one.
    Restart(PublicKey),
}

pub(super) fn node_step(before: Option<PublicKey>, now: Option<PublicKey>) -> NodeStep {
    match (before, now) {
        (None, None) => NodeStep::Keep,
        (None, Some(_)) => NodeStep::Stop,
        (Some(k), None) => NodeStep::Start(k),
        (Some(k), Some(n)) if k == n => NodeStep::Keep,
        (Some(k), Some(_)) => NodeStep::Restart(k),
    }
}

/// How long to wait for a stopped node to let go of its folder before starting the real one.
const NODE_STOP_WAIT: Duration = Duration::from_secs(10);

/// Puts the app-wide state back as `saved` had it. `real_app_dir` is the app's own folder.
pub(super) fn put_back(
    saved: AppWide,
    real_app_dir: &Path,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
) {
    set_ponc_miner_threads(saved.threads);
    set_gpu_zk_boost_enabled(saved.gpu);
    put_back_peer_books(saved.peers);
    let now = running_rewards();
    for (i, slot) in [t_port, m_port].into_iter().enumerate() {
        let is_mainnet = i == 1;
        let mut step = node_step(saved.nodes[i], now[i]);
        // The decoy moved the node to another port (`home_node`): back to the real wallet's,
        // where its phone looks for it.
        if let (NodeStep::Keep, Some(k)) = (step, saved.nodes[i])
            && super::home_node::moved_off_fixed_port(real_app_dir, is_mainnet)
        {
            step = NodeStep::Restart(k);
        }
        let start = match step {
            NodeStep::Keep => continue,
            NodeStep::Stop => {
                stop_node_if_running(slot);
                continue;
            }
            NodeStep::Start(k) => k,
            NodeStep::Restart(k) => {
                let old = *slot.lock().unwrap();
                stop_node_if_running(slot);
                // The node's folder is the same: wait for the old one to let go of it.
                let until = Instant::now() + NODE_STOP_WAIT;
                while old.is_some_and(node_alive) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(50));
                }
                k
            }
        };
        ensure_node_running(real_app_dir, is_mainnet, start, slot);
    }
}

#[cfg(test)]
mod tests;
