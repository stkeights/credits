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

//! Starts and stops Desktop's own background nodes.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::PublicKey;
use xcr_node::{MeshPeerConfig, run_mesh_peer_with_reward_pubkey};

use super::dispatch::CommandCtx;
use super::snapshot::lock_unpoisoned;
use super::wallet_route;

/// A node that runs: its port, the wallet that started it and the key it earns for (that
/// wallet's own, or a phone's it chose: [`super::home_node`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RunningNode {
    pub(super) port: u16,
    pub(super) wallet: PublicKey,
    pub(super) earns_for: PublicKey,
}

/// The node each network's slot runs (practice, mainnet), from its start until its thread
/// ends. What a decoy session keeps, to put the real wallet's nodes back as they were
/// ([`super::app_wide`]).
static RUNNING: Mutex<[Option<RunningNode>; 2]> = Mutex::new([None, None]);

/// The wallet each network's node was started for (practice, mainnet), while it runs.
pub(super) fn running_rewards() -> [Option<PublicKey>; 2] {
    lock_unpoisoned(&RUNNING).map(|n| n.map(|r| r.wallet))
}

/// `is_mainnet`'s node, while it runs.
pub(super) fn running_node(is_mainnet: bool) -> Option<RunningNode> {
    lock_unpoisoned(&RUNNING)[usize::from(is_mainnet)]
}

/// How long to wait for a stopped node to let go of its folder and port.
const NODE_STOP_WAIT: Duration = Duration::from_secs(10);

/// Waits (a few seconds at most) for the node started on `port` to end.
pub(super) fn wait_for_node_to_end(port: u16) {
    let until = std::time::Instant::now() + NODE_STOP_WAIT;
    while node_alive(port) && std::time::Instant::now() < until {
        thread::sleep(Duration::from_millis(50));
    }
}

/// True while a node thread started on `port` has not ended.
pub(super) fn node_alive(port: u16) -> bool {
    lock_unpoisoned(&RUNNING)
        .iter()
        .flatten()
        .any(|r| r.port == port)
}

pub(super) fn ensure_node_running(
    app_dir: &Path,
    is_mainnet: bool,
    reward_pubkey: PublicKey,
    port_slot: &Arc<Mutex<Option<u16>>>,
) {
    // The node lives in the app's own folder, never a decoy session's throwaway one.
    let app_dir = &crate::safety_tab::real_dir(app_dir);
    // Never mine real money into a wallet whose key an earlier build made guessable; earn for
    // a phone's wallet instead when the open wallet chose one (`home_node`).
    let Some(earns_for) = super::home_node::earn_for(app_dir, is_mainnet, reward_pubkey) else {
        return;
    };
    {
        let guard = lock_unpoisoned(port_slot);
        if guard.is_some() {
            return;
        }
    }
    // The same port every time, so a phone that uses this node finds it again.
    let port = super::home_node::port_to_start(app_dir, is_mainnet);
    // A new node starts behind: wallet requests stay on the fallback until it has caught up.
    wallet_route::forget_port(port);
    *lock_unpoisoned(port_slot) = Some(port);
    let net = usize::from(is_mainnet);
    lock_unpoisoned(&RUNNING)[net] = Some(RunningNode {
        port,
        wallet: reward_pubkey,
        earns_for,
    });

    let sub_dir = if is_mainnet {
        app_dir.join("mainnet-node")
    } else {
        app_dir.join("testnet-node")
    };
    let network = if is_mainnet {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    };
    let seed_peers =
        xcr_p2p::resolve_network_bootstrap_peers(network, Duration::from_millis(1_500));
    // The app's own node folder: one from an earlier run of the practice network is kept beside
    // it, and the node starts fresh and catches up.
    let _ = xcr_node::set_aside_refused_data_folder(&sub_dir, network);
    let cfg = MeshPeerConfig {
        network,
        bind_addr: SocketAddr::from(([0, 0, 0, 0], port)),
        data_dir: sub_dir,
        seed_peers,
        min_quorum_peers: 3,
        epoch_interval: Duration::from_secs(60),
        rules: None,
    };
    let slot_clone = Arc::clone(port_slot);
    thread::spawn(move || {
        let _ = run_mesh_peer_with_reward_pubkey(cfg, Some(earns_for));
        let mut slot = lock_unpoisoned(&slot_clone);
        // A restart may already have put a new node in the slot: only clear our own.
        if *slot == Some(port) {
            *slot = None;
        }
        drop(slot);
        let mut running = lock_unpoisoned(&RUNNING);
        if running[net].is_some_and(|r| r.port == port) {
            running[net] = None;
        }
        drop(running);
        wallet_route::forget_port(port);
    });
}

pub(super) fn stop_node_if_running(port_slot: &Arc<Mutex<Option<u16>>>) {
    let maybe_port = *lock_unpoisoned(port_slot);
    if let Some(port) = maybe_port {
        wallet_route::forget_port(port);
        let local_ep = SocketAddr::from(([127, 0, 0, 1], port));
        let _ = xcr_wallet::cli_shutdown_daemon(local_ep);
        // Wait for the node thread itself to exit and clear its slot before returning,
        // avoiding port/DB-lock races if another node starts immediately afterwards.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if *lock_unpoisoned(port_slot) != Some(port) {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut slot = lock_unpoisoned(port_slot);
        if *slot == Some(port) {
            *slot = None;
        }
    }
}

/// Stops both nodes as the app closes.
pub(super) fn handle_shutdown_all(ctx: &CommandCtx<'_>) {
    stop_node_if_running(ctx.t_port);
    stop_node_if_running(ctx.m_port);
}
