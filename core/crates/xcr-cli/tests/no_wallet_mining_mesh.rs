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

//! **Phones don't mine.** A real practice-network node process refuses the retired requests a
//! phone once mined with: it hands out no mining job and takes no earn-only share, so a wallet
//! without a node has no way to earn from mining.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, RETIRED_REQUEST_TAGS,
};

const ENV_PEER_DATADIR: &str = "XCR_TEST_NO_WALLET_MINING_DATADIR";

struct RunningPeer {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_peer(data_dir: &Path) -> RunningPeer {
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg("a_node_refuses_to_hand_out_or_take_wallet_mining_work")
        .arg("--nocapture")
        .env(ENV_PEER_DATADIR, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node process");
    let stdout = child.stdout.take().expect("node stdout");
    // Held from here on, so the process is killed and waited for even if startup fails.
    let mut peer = RunningPeer {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            peer.addr = rest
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

fn bind_verified_rpc_endpoint(node: SocketAddr) -> DatagramEndpoint {
    let mut ep = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0xc11e_9001,
        Duration::from_secs(5),
    )
    .expect("bind test rpc socket");
    // Complete return-routability cookie handshake first (`LookupStealthAddress` always requests a
    // cookie even on loopback, and echoing it marks this socket cookie-verified so `C-5` lets
    // malformed retired tags reach `on_client_rpc` and receive an explicit refusal instead of
    // being silently dropped at the unauthenticated transport edge).
    let probe = NodeRpcRequest::LookupStealthAddress {
        id: xcr_primitives::Hash32::ZERO,
    }
    .encode();
    ep.send_1rtt_raw(node, ChannelTag::ClientRpcRequest, &probe)
        .expect("send cookie probe");
    let cookie = loop {
        let (src, pkt) = ep.recv_packet().expect("recv RetryWithCookie");
        if src == node && pkt.frame.channel == ChannelTag::ClientRpcResponse {
            match NodeRpcResponse::decode(&pkt.frame.payload).expect("decode cookie challenge") {
                NodeRpcResponse::RetryWithCookie { cookie } => break cookie,
                other => panic!("expected RetryWithCookie, got {other:?}"),
            }
        }
    };
    let verify = NodeRpcRequest::WithCookie {
        cookie,
        inner: Box::new(NodeRpcRequest::GetStatus),
    }
    .encode();
    ep.send_1rtt_raw(node, ChannelTag::ClientRpcRequest, &verify)
        .expect("send cookie verification");
    loop {
        let (src, pkt) = ep.recv_packet().expect("recv Status");
        if src == node && pkt.frame.channel == ChannelTag::ClientRpcResponse {
            match NodeRpcResponse::decode(&pkt.frame.payload).expect("decode Status") {
                NodeRpcResponse::Status { .. } => return ep,
                other => panic!("expected Status after cookie verification, got {other:?}"),
            }
        }
    }
}

fn send_raw_rpc_on(ep: &mut DatagramEndpoint, node: SocketAddr, payload: &[u8]) -> NodeRpcResponse {
    ep.send_1rtt_raw(node, ChannelTag::ClientRpcRequest, payload)
        .expect("send raw retired rpc");
    loop {
        let (src, pkt) = ep.recv_packet().expect("recv refusal");
        if src == node && pkt.frame.channel == ChannelTag::ClientRpcResponse {
            return NodeRpcResponse::decode(&pkt.frame.payload).expect("decode rpc response");
        }
    }
}

#[test]
fn a_node_refuses_to_hand_out_or_take_wallet_mining_work() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_PEER_DATADIR) {
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_millis(700),
            rules: None,
        })
        .expect("run node");
        return;
    }

    let base = env::temp_dir().join(format!("xcr_no_wallet_mining_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let node = spawn_peer(&base.join("node"));

    // Retired phone-mining tags: 160 = GetMiningJob, 161 = SubmitEarnOnlyShare.
    for tag in [160u8, 161u8] {
        assert!(
            RETIRED_REQUEST_TAGS.contains(&tag),
            "retired mining tag {tag} must stay listed in RETIRED_REQUEST_TAGS"
        );
        assert_eq!(NodeRpcRequest::decode(&[tag]), None);
    }

    let phone = xcr_sdk::account_keypair(&[0x6d; 32]);
    // 1. Unauthenticated raw retired tag is silently dropped at the transport edge (`C-5`).
    let mut unauth_ep = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        0xc11e_9002,
        Duration::from_millis(300),
    )
    .expect("bind unauth probe socket");
    unauth_ep
        .send_1rtt_raw(node.addr, ChannelTag::ClientRpcRequest, &[160u8])
        .expect("send unauth retired rpc");
    assert!(
        unauth_ep.recv_packet().is_err(),
        "unauthenticated malformed retired RPC must be dropped silently"
    );

    // 2. Cookie-verified RPC socket receives an explicit malformed-request refusal for both
    //    retired phone-mining tags (160 = GetMiningJob, 161 = SubmitEarnOnlyShare).
    let mut ep = bind_verified_rpc_endpoint(node.addr);
    let job_reply = send_raw_rpc_on(&mut ep, node.addr, &[160u8]);
    assert!(
        matches!(job_reply, NodeRpcResponse::Error(ref msg) if msg.contains("malformed")),
        "expected retired GetMiningJob (tag 160) refusal, got {job_reply:?}"
    );
    let mut share_payload = vec![161u8];
    share_payload.extend_from_slice(&0u64.to_le_bytes()); // epoch
    share_payload.extend_from_slice(&1u64.to_le_bytes()); // nonce
    share_payload.extend_from_slice(&0u32.to_le_bytes()); // signal_bits
    let pk = phone.public_key();
    share_payload.push(pk.scheme as u8);
    share_payload.extend_from_slice(pk.merkle_root.as_bytes());
    let share_reply = send_raw_rpc_on(&mut ep, node.addr, &share_payload);
    assert!(
        matches!(share_reply, NodeRpcResponse::Error(ref msg) if msg.contains("malformed")),
        "expected retired SubmitEarnOnlyShare (tag 161) refusal, got {share_reply:?}"
    );

    drop(node);
    let _ = fs::remove_dir_all(&base);
}
