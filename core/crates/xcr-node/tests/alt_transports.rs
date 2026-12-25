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

//! End-to-end wiring tests for alternative non-IP transports (`CLAIM-SAFE-07b`):
//!
//! 1. `OverlayPubkeyRoute` multi-locator announcement (`GetTransportLocators`) & payload delivery
//!    between two live `run_mesh_peer` nodes configured via `alt_transports.txt`.
//! 2. KISS-framed `SubGhzLoRa` (<=222B multi-fragment) and `BleLocalMesh` (<=244B multi-fragment)
//!    delivery into live nodes, plus rejection of MAC-tampered radio frames.
//! 3. `DelayTolerantBundle` store-and-forward `LocalityBridgeCommit` via
//!    `SubmitLocalityBridgeCommit` RPC -> spool courier copy -> second node restart ->
//!    `GetLocalityBridgeStatus` confirming durable acceptance, replay rejection, and
//!    non-conserving commit rejection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_p2p::alt_transport::{
    AltLinkEnvelope, AltTransportDriver, BLE_MTU, LORA_MTU, PacketRadioKissDriver, kiss_encode,
};
use xcr_p2p::{
    LocalityBridgeCommit, MultiTransportPeerRecord, NodeRpcRequest, NodeRpcResponse,
    TransportLocator, rpc_call,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_secrets::read_admin_token;

const CHILD_TEST: &str = "overlay_pubkey_locator_announcement_and_payload_delivery";
const ENV_DATADIR: &str = "XCR_TEST_ALT_DATADIR";
const ENV_BIND: &str = "XCR_TEST_ALT_BIND";
const ENV_SEEDS: &str = "XCR_TEST_ALT_SEEDS";
const ALT_CONFIG_FILE: &str = "alt_transports.txt";

struct RunningNode {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    bind: SocketAddr,
    data_dir: PathBuf,
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_alt_node(data_dir: &Path, bind: &str, seeds: &[SocketAddr]) -> RunningNode {
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg(CHILD_TEST)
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
        .expect("spawn alt transport node");
    let mut reader = BufReader::new(child.stdout.take().expect("node stdout"));
    let mut node = RunningNode {
        child: Some(child),
        _stdout: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.to_path_buf(),
    };
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            node.bind = rest
                .split_whitespace()
                .next()
                .expect("bind address")
                .parse()
                .expect("socket address");
            node._stdout = Some(reader);
            return node;
        }
    }
}

fn maybe_run_child() -> bool {
    let Ok(dir) = env::var(ENV_DATADIR) else {
        return false;
    };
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
    .expect("run mesh peer");
    true
}

fn reserve_udp_addr() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral loopback");
    sock.local_addr().expect("local addr")
}

fn hex32(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn encode_locator(loc: &TransportLocator) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(loc.encode_into(&mut out));
    out
}

fn node_validator_address(node: &RunningNode) -> Address {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(NodeRpcResponse::Status {
            validator_address, ..
        }) = rpc_call(
            node.bind,
            &NodeRpcRequest::GetStatus,
            Duration::from_secs(2),
        ) {
            return validator_address;
        }
        assert!(Instant::now() < deadline, "timed out querying GetStatus");
        thread::sleep(Duration::from_millis(100));
    }
}

fn get_transport_locators(
    node: &RunningNode,
    filter: Option<Address>,
) -> Vec<MultiTransportPeerRecord> {
    match rpc_call(
        node.bind,
        &NodeRpcRequest::GetTransportLocators { node: filter },
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::TransportLocators { records }) => records
            .into_iter()
            .filter_map(|raw| MultiTransportPeerRecord::from_bytes(&raw))
            .collect(),
        _ => Vec::new(),
    }
}

fn submit_bridge_commit_rpc(
    node: &RunningNode,
    commit: LocalityBridgeCommit,
    target_locator_bytes: Vec<u8>,
) -> (bool, Hash32, u64, u64, String) {
    let inner = NodeRpcRequest::SubmitLocalityBridgeCommit {
        source_zone_id: commit.source_zone_id,
        target_zone_id: commit.target_zone_id,
        source_epoch: commit.source_epoch,
        burned_on_source: commit.burned_on_source,
        claimable_on_target: commit.claimable_on_target,
        stark_state_root: commit.stark_state_root,
        target_locator_bytes,
    };
    let req = match read_admin_token(&node.data_dir) {
        Some(token) => NodeRpcRequest::WithAdminToken {
            token,
            inner: Box::new(inner),
        },
        None => inner,
    };
    match rpc_call(node.bind, &req, Duration::from_secs(3)).expect("SubmitLocalityBridgeCommit RPC")
    {
        NodeRpcResponse::LocalityBridgeStatus {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        } => (
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        ),
        other => panic!("unexpected SubmitLocalityBridgeCommit reply: {other:?}"),
    }
}

fn bridge_status_rpc(
    node: &RunningNode,
    nullifier: Hash32,
) -> Option<(bool, Hash32, u64, u64, String)> {
    match rpc_call(
        node.bind,
        &NodeRpcRequest::GetLocalityBridgeStatus { nullifier },
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::LocalityBridgeStatus {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        }) => Some((
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        )),
        _ => None,
    }
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(150));
    }
}

/// Proves CLAIM-SAFE-07b.
#[test]
fn overlay_pubkey_locator_announcement_and_payload_delivery() {
    if maybe_run_child() {
        return;
    }

    let base = env::temp_dir().join(format!("xcr_alt_overlay_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dir_a = base.join("node_a");
    let dir_b = base.join("node_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let ov_addr_a = reserve_udp_addr();
    let ov_addr_b = reserve_udp_addr();
    let pk_a = [0xa1u8; 32];
    let pk_b = [0xb2u8; 32];
    let pk_a_hex = hex32(0xa1);
    let pk_b_hex = hex32(0xb2);
    let overlay_key_hex = hex32(0x55);

    fs::write(
        dir_a.join(ALT_CONFIG_FILE),
        format!("overlay {pk_a_hex} {ov_addr_a} {pk_b_hex}={ov_addr_b} key={overlay_key_hex}\n"),
    )
    .unwrap();
    fs::write(
        dir_b.join(ALT_CONFIG_FILE),
        format!("overlay {pk_b_hex} {ov_addr_b} {pk_a_hex}={ov_addr_a} key={overlay_key_hex}\n"),
    )
    .unwrap();

    // No UDP seed peers between A and B: discovery and delivery happen strictly over OverlayPubkeyRoute!
    let node_a = spawn_alt_node(&dir_a, "127.0.0.1:0", &[]);
    let node_b = spawn_alt_node(&dir_b, "127.0.0.1:0", &[]);

    let addr_a = node_validator_address(&node_a);
    let addr_b = node_validator_address(&node_b);

    wait_until(
        "Node B to receive Node A's OverlayPubkeyRoute locator record",
        20,
        || {
            get_transport_locators(&node_b, Some(addr_a))
                .iter()
                .any(|r| {
                    r.node_address == addr_a
                        && r.locators
                            .contains(&TransportLocator::OverlayPubkeyRoute(pk_a))
                })
        },
    );
    wait_until(
        "Node A to receive Node B's OverlayPubkeyRoute locator record",
        20,
        || {
            get_transport_locators(&node_a, Some(addr_b))
                .iter()
                .any(|r| {
                    r.node_address == addr_b
                        && r.locators
                            .contains(&TransportLocator::OverlayPubkeyRoute(pk_b))
                })
        },
    );

    // Deliver a LocalityBridgeCommit payload directly from Node A to Node B over OverlayPubkeyRoute.
    let commit = LocalityBridgeCommit {
        source_zone_id: 10,
        target_zone_id: 20,
        source_epoch: EpochId(7),
        burned_on_source: Amount::from_credits(50).unwrap(),
        claimable_on_target: Amount::from_credits(50).unwrap(),
        stark_state_root: Hash32::from_bytes([0x5a; 32]),
    };
    let target_bytes = encode_locator(&TransportLocator::OverlayPubkeyRoute(pk_b));
    let (accepted, nullifier, _, _, _) = submit_bridge_commit_rpc(&node_a, commit, target_bytes);
    assert!(accepted);
    assert_eq!(nullifier, commit.bridge_nullifier());

    wait_until(
        "Node B to accept overlay-delivered bridge commit",
        15,
        || {
            bridge_status_rpc(&node_b, nullifier)
                .is_some_and(|(ok, n, _, del, _)| ok && n == nullifier && del >= 1)
        },
    );

    drop((node_a, node_b));
    let _ = fs::remove_dir_all(&base);
}

/// Proves CLAIM-SAFE-07b.
#[test]
fn kiss_framed_lora_and_ble_multi_fragment_delivery_and_tamper_rejection() {
    if maybe_run_child() {
        return;
    }

    let base = env::temp_dir().join(format!("xcr_alt_radio_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dir_node = base.join("radio_node");
    fs::create_dir_all(&dir_node).unwrap();

    let lora_node_addr = reserve_udp_addr();
    let lora_peer_addr = reserve_udp_addr();
    let ble_node_addr = reserve_udp_addr();
    let ble_peer_addr = reserve_udp_addr();
    let key = [0x6du8; 32];
    let key_hex = hex32(0x6d);

    fs::write(
        dir_node.join(ALT_CONFIG_FILE),
        format!(
            "lora 915000 1 {lora_node_addr} {lora_peer_addr} {key_hex}\n\
             ble 0a:0b:0c:0d:0e:01 {ble_node_addr} {ble_peer_addr} {key_hex}\n"
        ),
    )
    .unwrap();

    let node = spawn_alt_node(&dir_node, "127.0.0.1:0", &[]);
    let _ = node_validator_address(&node);

    // Build two large (>350 byte) MultiTransportPeerRecords that exceed BOTH LoRa (222B) and BLE (244B)
    // MTUs so PacketRadioKissDriver MUST split them into multiple KISS-framed XRF1 fragments.
    let lora_peer_id = Address::from_bytes([0x41; 32]);
    let lora_big_record = MultiTransportPeerRecord {
        node_address: lora_peer_id,
        locators: vec![
            TransportLocator::SubGhzLoRa {
                freq_khz: 915_000,
                slot: 2,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://lora-relay-1.xcr/{}", "a".repeat(90)),
                one_way_light_secs: 2,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://lora-relay-2.xcr/{}", "b".repeat(90)),
                one_way_light_secs: 3,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://lora-relay-3.xcr/{}", "c".repeat(90)),
                one_way_light_secs: 4,
            },
        ],
    };
    let lora_rec_bytes = lora_big_record.to_bytes().unwrap();
    assert!(lora_rec_bytes.len() > LORA_MTU);

    let ble_peer_id = Address::from_bytes([0x42; 32]);
    let ble_big_record = MultiTransportPeerRecord {
        node_address: ble_peer_id,
        locators: vec![
            TransportLocator::BleLocalMesh([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x02]),
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://ble-relay-1.xcr/{}", "d".repeat(90)),
                one_way_light_secs: 1,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://ble-relay-2.xcr/{}", "e".repeat(90)),
                one_way_light_secs: 1,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: format!("dtn://ble-relay-3.xcr/{}", "f".repeat(90)),
                one_way_light_secs: 1,
            },
        ],
    };
    let ble_rec_bytes = ble_big_record.to_bytes().unwrap();
    assert!(ble_rec_bytes.len() > BLE_MTU);

    // 1. Tampered single KISS frames on both LoRa and BLE must be rejected by the live node.
    let tampered_id = Address::from_bytes([0xfe; 32]);
    let tampered_rec = MultiTransportPeerRecord {
        node_address: tampered_id,
        locators: vec![TransportLocator::SubGhzLoRa {
            freq_khz: 915_000,
            slot: 9,
        }],
    }
    .to_bytes()
    .unwrap();
    let mut forged_lora = AltLinkEnvelope::seal_peer_locator_record(
        &TransportLocator::SubGhzLoRa {
            freq_khz: 915_000,
            slot: 2,
        },
        &key,
        &tampered_rec,
    )
    .unwrap();
    let last_l = forged_lora.len() - 1;
    forged_lora[last_l] ^= 0x01;

    let mut forged_ble = AltLinkEnvelope::seal_peer_locator_record(
        &TransportLocator::BleLocalMesh([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x02]),
        &key,
        &tampered_rec,
    )
    .unwrap();
    let last_b = forged_ble.len() - 1;
    forged_ble[last_b] ^= 0x01;

    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    attacker
        .send_to(&kiss_encode(&forged_lora), lora_node_addr)
        .unwrap();
    attacker
        .send_to(&kiss_encode(&forged_ble), ble_node_addr)
        .unwrap();

    // 2. Authentic multi-fragment KISS LoRa (<=222B/frag) and BLE (<=244B/frag) delivery.
    let lora_src = TransportLocator::SubGhzLoRa {
        freq_khz: 915_000,
        slot: 2,
    };
    let lora_dst = TransportLocator::SubGhzLoRa {
        freq_khz: 915_000,
        slot: 1,
    };
    let mut lora_tx =
        PacketRadioKissDriver::bind_udp(lora_src.clone(), lora_peer_addr, lora_node_addr, key)
            .unwrap();
    assert_eq!(lora_tx.mtu(), LORA_MTU);
    let lora_env =
        AltLinkEnvelope::seal_peer_locator_record(&lora_src, &key, &lora_rec_bytes).unwrap();
    lora_tx.send_to(&lora_dst, &lora_env).unwrap();

    let ble_src = TransportLocator::BleLocalMesh([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x02]);
    let ble_dst = TransportLocator::BleLocalMesh([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x01]);
    let mut ble_tx =
        PacketRadioKissDriver::bind_udp(ble_src.clone(), ble_peer_addr, ble_node_addr, key)
            .unwrap();
    assert_eq!(ble_tx.mtu(), BLE_MTU);
    let ble_env =
        AltLinkEnvelope::seal_peer_locator_record(&ble_src, &key, &ble_rec_bytes).unwrap();
    ble_tx.send_to(&ble_dst, &ble_env).unwrap();

    wait_until(
        "live node to reassemble and index both multi-fragment KISS LoRa and BLE records",
        15,
        || {
            get_transport_locators(&node, Some(lora_peer_id)) == vec![lora_big_record.clone()]
                && get_transport_locators(&node, Some(ble_peer_id)) == vec![ble_big_record.clone()]
        },
    );

    // Tampered records were never accepted into the locator book.
    assert!(
        get_transport_locators(&node, Some(tampered_id)).is_empty(),
        "tampered KISS radio frame must be rejected"
    );

    drop(node);
    let _ = fs::remove_dir_all(&base);
}

/// Proves CLAIM-SAFE-07b.
#[test]
fn dtn_store_and_forward_locality_bridge_survives_restart_and_blocks_replay_and_inflation() {
    if maybe_run_child() {
        return;
    }

    let base = env::temp_dir().join(format!("xcr_alt_dtn_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dir_earth = base.join("earth");
    let dir_mars = base.join("mars");
    let spool_earth = base.join("spool_earth");
    let spool_mars = base.join("spool_mars");
    fs::create_dir_all(&dir_earth).unwrap();
    fs::create_dir_all(&dir_mars).unwrap();

    let dtn_key_hex = hex32(0x7c);
    fs::write(
        dir_earth.join(ALT_CONFIG_FILE),
        format!(
            "dtn dtn://earth.xcr/relay 740 {} {dtn_key_hex}\n",
            spool_earth.display()
        ),
    )
    .unwrap();
    fs::write(
        dir_mars.join(ALT_CONFIG_FILE),
        format!(
            "dtn dtn://mars.xcr/relay 740 {} {dtn_key_hex}\n",
            spool_mars.display()
        ),
    )
    .unwrap();

    let earth = spawn_alt_node(&dir_earth, "127.0.0.1:0", &[]);
    let mars = spawn_alt_node(&dir_mars, "127.0.0.1:0", &[]);
    let _ = node_validator_address(&earth);
    let _ = node_validator_address(&mars);

    let target_mars = TransportLocator::DelayTolerantBundle {
        endpoint_id: "dtn://mars.xcr/relay".to_owned(),
        one_way_light_secs: 740,
    };
    let target_bytes = encode_locator(&target_mars);

    // 1. Non-conserving bridge commit is rejected immediately.
    let bad_commit = LocalityBridgeCommit {
        source_zone_id: 1,
        target_zone_id: 2,
        source_epoch: EpochId(100),
        burned_on_source: Amount::from_credits(250).unwrap(),
        claimable_on_target: Amount::from_credits(251).unwrap(),
        stark_state_root: Hash32::from_bytes([0x99; 32]),
    };
    let (bad_ok, _, bad_pending, _, _) =
        submit_bridge_commit_rpc(&earth, bad_commit, target_bytes.clone());
    assert!(!bad_ok, "non-conserving LocalityBridgeCommit was accepted");
    assert_eq!(bad_pending, 0);

    // 2. Valid conserving bridge commit is accepted and written to Earth's DTN outbox.
    let good_commit = LocalityBridgeCommit {
        source_zone_id: 1,
        target_zone_id: 2,
        source_epoch: EpochId(100),
        burned_on_source: Amount::from_credits(250).unwrap(),
        claimable_on_target: Amount::from_credits(250).unwrap(),
        stark_state_root: Hash32::from_bytes([0x99; 32]),
    };
    let (ok, nullifier, pending_outbox, delivered_count, _) =
        submit_bridge_commit_rpc(&earth, good_commit, target_bytes.clone());
    assert!(ok);
    assert_eq!(nullifier, good_commit.bridge_nullifier());
    assert_eq!(pending_outbox, 1);
    assert_eq!(delivered_count, 0);

    // 3. Replaying the same commit on Earth is rejected.
    let (earth_replay_ok, _, _, _, _) =
        submit_bridge_commit_rpc(&earth, good_commit, target_bytes.clone());
    assert!(!earth_replay_ok, "replayed commit on Earth was accepted");

    // 4. Physical/delay-tolerant courier copies `.xdtn` bundle(s) from Earth outbox -> Mars inbox.
    let outbox_files: Vec<PathBuf> = fs::read_dir(spool_earth.join("outbox"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xdtn"))
        .collect();
    assert_eq!(outbox_files.len(), 1);
    for src in &outbox_files {
        let dst = spool_mars.join("inbox").join(src.file_name().unwrap());
        fs::copy(src, dst).unwrap();
    }

    // 5. Mars processes the DTN inbox bundle and reports it accepted & delivered.
    wait_until("Mars node to deliver DTN LocalityBridgeCommit", 15, || {
        bridge_status_rpc(&mars, nullifier)
            .is_some_and(|(ok, n, _, del, _)| ok && n == nullifier && del == 1)
    });

    // 6. Restart Mars node on the same data_dir + DTN spool: status persists and replay is blocked.
    drop(mars);
    let mars_restarted = spawn_alt_node(&dir_mars, "127.0.0.1:0", &[]);
    let _ = node_validator_address(&mars_restarted);

    let (persisted_ok, persisted_null, _, persisted_del, _) =
        bridge_status_rpc(&mars_restarted, nullifier).expect("status after Mars restart");
    assert!(persisted_ok);
    assert_eq!(persisted_null, nullifier);
    assert_eq!(persisted_del, 1);

    // Re-copying the courier bundle AND re-submitting via RPC on restarted Mars must both fail replay.
    for src in &outbox_files {
        let dst = spool_mars.join("inbox").join(src.file_name().unwrap());
        fs::copy(src, dst).unwrap();
    }
    let (mars_replay_ok, _, _, mars_replay_del, _) =
        submit_bridge_commit_rpc(&mars_restarted, good_commit, target_bytes);
    assert!(
        !mars_replay_ok,
        "replayed nullifier after restart was accepted"
    );
    assert_eq!(mars_replay_del, 1);

    // Give restarted Mars a moment to sweep the re-copied inbox file and confirm delivered_count stays 1.
    thread::sleep(Duration::from_millis(400));
    let (still_ok, _, _, still_del, _) =
        bridge_status_rpc(&mars_restarted, nullifier).expect("status after replay sweep");
    assert!(still_ok);
    assert_eq!(still_del, 1);

    drop((earth, mars_restarted));
    let _ = fs::remove_dir_all(&base);
}
