// SPDX-License-Identifier: Apache-2.0

//! Starts and stops Desktop's own background nodes.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::PublicKey;
use xcr_node::{MeshPeerConfig, run_mesh_peer_with_reward_pubkey};

use super::dispatch::CommandCtx;
use super::wallet_move_ops::seed_checked_current;
use super::{MAINNET_SEEDS, TESTNET_SEEDS, wallet_route};

fn pick_ephemeral_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .unwrap_or(19501)
}

/// The node each network's slot runs (practice, mainnet): its port and the key it earns for,
/// from its start until its thread ends. What a decoy session keeps, to put the real wallet's
/// nodes back as they were ([`super::app_wide`]).
static RUNNING: Mutex<[Option<(u16, PublicKey)>; 2]> = Mutex::new([None, None]);

/// The key each network's node earns for (practice, mainnet), while it runs.
pub(super) fn running_rewards() -> [Option<PublicKey>; 2] {
    RUNNING.lock().unwrap().map(|n| n.map(|(_, key)| key))
}

/// True while a node thread started on `port` has not ended.
pub(super) fn node_alive(port: u16) -> bool {
    RUNNING
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .any(|(p, _)| *p == port)
}

pub(super) fn ensure_node_running(
    app_dir: &Path,
    is_mainnet: bool,
    reward_pubkey: PublicKey,
    port_slot: &Arc<Mutex<Option<u16>>>,
) {
    // The node lives in the app's own folder, never a decoy session's throwaway one.
    let app_dir = &crate::safety_tab::real_dir(app_dir);
    // Never mine real money into a wallet whose key an earlier build made guessable.
    if is_mainnet && !seed_checked_current(app_dir, &reward_pubkey) {
        return;
    }
    {
        let guard = port_slot.lock().unwrap();
        if guard.is_some() {
            return;
        }
    }
    let port = pick_ephemeral_port();
    // A new node starts behind: wallet requests stay on the fallback until it has caught up.
    wallet_route::forget_port(port);
    *port_slot.lock().unwrap() = Some(port);
    let net = usize::from(is_mainnet);
    RUNNING.lock().unwrap()[net] = Some((port, reward_pubkey));

    let sub_dir = if is_mainnet {
        app_dir.join("mainnet-node")
    } else {
        app_dir.join("testnet-node")
    };
    let seeds_raw = if is_mainnet {
        MAINNET_SEEDS
    } else {
        TESTNET_SEEDS
    };
    let seed_peers: Vec<SocketAddr> = seeds_raw.iter().filter_map(|s| s.parse().ok()).collect();
    let network = if is_mainnet {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    };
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
        let _ = run_mesh_peer_with_reward_pubkey(cfg, Some(reward_pubkey));
        let mut slot = slot_clone.lock().unwrap();
        // A restart may already have put a new node in the slot: only clear our own.
        if *slot == Some(port) {
            *slot = None;
        }
        drop(slot);
        let mut running = RUNNING.lock().unwrap();
        if running[net].is_some_and(|(p, _)| p == port) {
            running[net] = None;
        }
        drop(running);
        wallet_route::forget_port(port);
    });
}

pub(super) fn stop_node_if_running(port_slot: &Arc<Mutex<Option<u16>>>) {
    let maybe_port = *port_slot.lock().unwrap();
    if let Some(port) = maybe_port {
        wallet_route::forget_port(port);
        let local_ep = SocketAddr::from(([127, 0, 0, 1], port));
        let _ = xcr_cli::cli_shutdown_daemon(local_ep);
        *port_slot.lock().unwrap() = None;
    }
}

/// Stops both nodes as the app closes.
pub(super) fn handle_shutdown_all(ctx: &CommandCtx<'_>) {
    stop_node_if_running(ctx.t_port);
    stop_node_if_running(ctx.m_port);
}
