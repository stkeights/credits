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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Nodes peer over IPv6 (`docs/LONG_TERM_SUSTAINABILITY.md` #7): two nodes on `[::1]` find each
//! other from a seed; a node listening on `[::]` (dual-stack) peers with an IPv4-only node and
//! knows it by its plain IPv4 address; and a node seeded only with addresses no peer can have
//! (the IPv6 unspecified and multicast addresses) dials nothing. The unspecified one matters:
//! sent to, it would reach the local host, here a real node.
//!
//! Hosts without IPv6 loopback skip the test, unless `XCR_REQUIRE_IPV6=1` (set in CI), where it
//! fails instead.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{EpochId, Hash32};

const TEST: &str = "nodes_peer_over_ipv6_and_dial_no_unreachable_address";
const ENV_DATADIR: &str = "XCR_TEST_IPV6_DATADIR";
const ENV_BIND: &str = "XCR_TEST_IPV6_BIND";
const ENV_SEEDS: &str = "XCR_TEST_IPV6_SEEDS";

struct RunningPeer {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    /// Where it listens, as it said on its `READY` line.
    bind: SocketAddr,
}

impl RunningPeer {
    /// Where to reach it: a node listening on an unspecified address answers on loopback.
    fn addr(&self) -> SocketAddr {
        let mut a = self.bind;
        if a.ip().is_unspecified() {
            a.set_ip(if a.is_ipv6() {
                "::1".parse().unwrap()
            } else {
                "127.0.0.1".parse().unwrap()
            });
        }
        a
    }
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_peer(data_dir: &Path, bind: &str, seeds: &[SocketAddr]) -> RunningPeer {
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg(TEST)
        .arg("--nocapture")
        .env(ENV_DATADIR, data_dir.as_os_str())
        .env(ENV_BIND, bind)
        .env(
            ENV_SEEDS,
            seeds
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node process");
    let mut reader = BufReader::new(child.stdout.take().expect("node stdout"));
    let mut peer = RunningPeer {
        child: Some(child),
        _stdout: None,
        bind: "[::1]:0".parse().unwrap(),
    };
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            peer.bind = rest
                .split_whitespace()
                .next()
                .expect("bind address")
                .parse()
                .expect("socket address");
            peer._stdout = Some(reader);
            return peer;
        }
    }
}

/// The peers `node` introduces a wallet to.
fn peers_of(node: &RunningPeer) -> BTreeSet<SocketAddr> {
    match rpc_call(
        node.addr(),
        &NodeRpcRequest::GetPeers { limit: 32 },
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::Peers { peers }) => peers.into_iter().collect(),
        _ => BTreeSet::new(),
    }
}

/// Active epoch and state root reported by `node` via `GetStatus`.
fn status_of(node: &RunningPeer) -> Option<(EpochId, Hash32)> {
    match rpc_call(
        node.addr(),
        &NodeRpcRequest::GetStatus,
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::Status {
            epoch, state_root, ..
        }) => Some((epoch, state_root)),
        _ => None,
    }
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

/// Whether this host has IPv6 loopback. Without it the test is skipped, except where
/// `XCR_REQUIRE_IPV6=1` says the host must have it: then it fails.
fn ipv6_or_skip() -> bool {
    match UdpSocket::bind("[::1]:0") {
        Ok(_) => true,
        Err(e) => {
            assert!(
                env::var("XCR_REQUIRE_IPV6").as_deref() != Ok("1"),
                "XCR_REQUIRE_IPV6=1 but this host can't bind [::1]: {e}"
            );
            eprintln!("{TEST}: skipped, no IPv6 loopback here ({e})");
            false
        }
    }
}

/// The wiring test for the IPv6 safeguard (item 7), listed under its claim once CI shows it
/// passing.
/// Proves CLAIM-SAFE-07.
#[test]
fn nodes_peer_over_ipv6_and_dial_no_unreachable_address() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_DATADIR) {
        let seed_peers = env::var(ENV_SEEDS)
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().expect("seed address"))
            .collect();
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::LocalDevnet,
            bind_addr: env::var(ENV_BIND).unwrap().parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers,
            min_quorum_peers: 2,
            epoch_interval: Duration::from_millis(700),
            rules: None,
        })
        .expect("run node");
        return;
    }
    if !ipv6_or_skip() {
        return;
    }

    let base = env::temp_dir().join(format!("xcr_ipv6_peers_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // Allowed: two IPv6 nodes, the second seeded with the first, meet over `[::1]`.
    let a = spawn_peer(&base.join("a"), "[::1]:0", &[]);
    assert!(a.bind.is_ipv6());
    let b = spawn_peer(&base.join("b"), "[::1]:0", &[a.bind]);
    // Refused: seeded only with the unspecified and a multicast address at A's port.
    let port = a.bind.port();
    let unreachable: Vec<SocketAddr> = [format!("[::]:{port}"), format!("[ff02::1]:{port}")]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let c = spawn_peer(&base.join("c"), "[::1]:0", &unreachable);

    wait_until("A and B to peer over IPv6", 30, || {
        peers_of(&a).contains(&b.bind) && peers_of(&b).contains(&a.bind)
    });

    // Dual-stack: a node listening on `[::]` peers with an IPv4-only node, and each knows the
    // other by its plain IPv4 address (never `::ffff:127.0.0.1`).
    let e = spawn_peer(&base.join("e"), "127.0.0.1:0", &[]);
    let d = spawn_peer(&base.join("d"), "[::]:0", &[e.bind]);
    let d_v4: SocketAddr = format!("127.0.0.1:{}", d.bind.port()).parse().unwrap();
    wait_until("the dual-stack node and the IPv4 node to peer", 30, || {
        peers_of(&d).contains(&e.bind) && peers_of(&e).contains(&d_v4)
    });
    assert!(
        peers_of(&d)
            .iter()
            .all(|p| !p.to_string().contains("::ffff:"))
    );

    // By now C has had every chance to dial: it never did, and no node met it.
    assert_eq!(
        peers_of(&c),
        BTreeSet::new(),
        "C dialled an address no peer can have"
    );
    assert!(!peers_of(&a).contains(&c.bind));

    drop((a, b, c, d, e));
    let _ = fs::remove_dir_all(&base);
}

/// Proves CLAIM-SAFE-07.
#[test]
fn dual_stack_bridge_connects_ipv4_only_and_ipv6_only_peers() {
    if !ipv6_or_skip() {
        return;
    }

    let base = env::temp_dir().join(format!("xcr_ipv6_bridge_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // Dual-stack bridge node D on `[::]:0`.
    let d = spawn_peer(&base.join("d"), "[::]:0", &[]);
    assert!(d.bind.is_ipv6() && d.bind.ip().is_unspecified());
    let d_port = d.bind.port();
    let d_v4: SocketAddr = format!("127.0.0.1:{d_port}").parse().unwrap();
    let d_v6: SocketAddr = format!("[::1]:{d_port}").parse().unwrap();

    // IPv4-only peer E seeded with D over IPv4, and IPv6-only peer A seeded with D over IPv6.
    let e = spawn_peer(&base.join("e"), "127.0.0.1:0", &[d_v4]);
    assert!(e.bind.is_ipv4());
    let a = spawn_peer(&base.join("a"), "[::1]:0", &[d_v6]);
    assert!(a.bind.is_ipv6() && !a.bind.ip().is_unspecified());

    // D bridges both peers simultaneously: E as plain IPv4 (no `::ffff:`) and A as native IPv6.
    wait_until(
        "dual-stack bridge D to connect both E (IPv4) and A (IPv6)",
        30,
        || {
            let d_peers = peers_of(&d);
            let e_peers = peers_of(&e);
            let a_peers = peers_of(&a);
            d_peers.contains(&e.bind)
                && d_peers.contains(&a.bind)
                && e_peers.contains(&d_v4)
                && a_peers.contains(&d_v6)
        },
    );

    let d_peers = peers_of(&d);
    assert!(
        d_peers.iter().all(|p| !p.to_string().contains("::ffff:")),
        "D leaked an IPv4-mapped address: {d_peers:?}"
    );
    assert!(d_peers.contains(&e.bind) && e.bind.is_ipv4());
    assert!(d_peers.contains(&a.bind) && a.bind.is_ipv6());

    // End-to-end mesh bridging through D: all 3 nodes mine, gossip shares across E <-> D <-> A,
    // seal past Epoch 0, and converge on an identical non-zero state root at epoch >= 1.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let cur = (status_of(&e), status_of(&d), status_of(&a));
        if let (Some((ee, er)), Some((de, dr)), Some((ae, ar))) = cur
            && ee.0 >= 1
            && ee == de
            && de == ae
            && er == dr
            && dr == ar
            && er != Hash32::ZERO
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for E (IPv4), D (dual-stack), and A (IPv6) to converge on identical state root at epoch >= 1; last_seen={cur:?}"
        );
        thread::sleep(Duration::from_millis(200));
    }

    // Family isolation holds even after DHT peer introductions from D:
    // E (IPv4-only) sees D over IPv4 and never dials A (IPv6);
    // A (specific IPv6 `[::1]`) sees D over IPv6 and never dials E (IPv4).
    let e_peers = peers_of(&e);
    assert!(e_peers.contains(&d_v4));
    assert!(
        !e_peers.contains(&a.bind) && e_peers.iter().all(SocketAddr::is_ipv4),
        "IPv4-only node E unexpectedly tracked an IPv6 peer: {e_peers:?}"
    );

    let a_peers = peers_of(&a);
    assert!(a_peers.contains(&d_v6));
    assert!(
        !a_peers.contains(&e.bind) && a_peers.iter().all(SocketAddr::is_ipv6),
        "IPv6-only node A unexpectedly tracked an IPv4 peer: {a_peers:?}"
    );

    drop((a, e, d));
    let _ = fs::remove_dir_all(&base);
}
