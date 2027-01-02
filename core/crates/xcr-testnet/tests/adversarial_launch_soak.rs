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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

//! Phase 5.2 real multi-node adversarial, chaos, compaction, stealth V3, Bitcoin `:8333` TCP
//! auto-unlock, Byzantine, and live crashing self-update rollback integration suite.
//!
//! Every scenario runs live OS node processes (`xcr-testnet-node` over the UDP `Relay`), real
//! loopback TCP/UDP sockets, real encrypted Noise handshakes, and real on-disk `XCRWAL02` WALs
//! without OS ACL mutations so the entire suite passes cleanly on both Linux CI and Windows hosts.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::genesis_beacon::DEVNET_REHEARSAL_GENESIS_UNIX;
use xcr_consensus::{
    DagOrderVote, NetworkProfile, QuorumCommittee, QuorumMember, RuleSchedule,
    VerifiableGenesisBeacon, dag_order_vote_message, tx_signing_digest,
};
use xcr_contracts::account_registration::sign_account_registration;
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_crypto::{
    InitiatorHandshake, Keypair, PeerIdentity, SessionCipher, SignatureScheme, StealthKeypair,
    derive_stealth_output, derive_stealth_output_with_ovk, handshake_network_id, os_random_32,
    sha256,
};
use xcr_epoch_kernel::node_consensus_rules::{DagOrderVoteIngestOutcome, DagOrderVotePool};
use xcr_node::self_update::{
    AutoUpdateMode, NodeSwarmUpdater, NoticePeriodAndRolloutGate, ShadowReplayEvidence,
    SwapAuthorizationError, SwarmChunkAssembler, TrialConductGate, authorize_binary_swap,
    constitution::node_money_report, install_authorized_executable,
};
use xcr_p2p::btc_genesis_fetch::genesis_chain_candidate_from_headers_reply;
use xcr_p2p::{
    CONTRACT_SEAL_PATIENCE, ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse,
    P2pHandshakePacket, P2pMessage, SealReserves, SyncItem, hello_chain_id_hash, rpc_call,
};
use xcr_primitives::{
    AccountState, Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32, MIN_BASE_FEE_BITS,
    StealthTransferOutput, Transaction, TransactionKind,
};
use xcr_release::{
    BinaryChunkTree, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
    PlatformTarget, ReleaseAuthority, ReleaseAuthorityPhase, ReleaseHandoverRules,
    ReleaseInstallContext, ReleaseSignalTally, SealedComputeWindow,
};
use xcr_state_transition::fast_pay::{stealth_claim_nullifier_v1, stealth_claim_nullifier_v2};
use xcr_testnet::{
    Account, Config, NETWORK, NodeStatus, Testnet, node_binary, recipient, wait_for,
};
use xcr_wal_store::PersistentLedger;
use xcr_wire_protocol::update_abi::{
    MIN_SHADOW_SEALS, ShadowCheckpointLine, format_self_check_ok, format_shadow_alive,
    format_shadow_checkpoint,
};

const WAIT: Duration = Duration::from_secs(120);
const RPC_TIMEOUT: Duration = Duration::from_secs(3);
const BTC_MAINNET_MAGIC: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];
const MAX_BTC_TEST_MSG_BYTES: usize = 256 * 1024;

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).expect("valid whole-XCR test amount")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = env::temp_dir().join(format!(
            "xcr-adv-soak-{}-{}-{tag}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        xcr_secrets::create_owner_only_dir(&path).expect("create owner-only temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Copies a live node's `credit.wal` into a temp path and replays it read-only without disturbing
/// the running process.
fn open_wal_copy(data_dir: &Path, tag: &str) -> PersistentLedger {
    let src = data_dir.join("credit.wal");
    let dst = env::temp_dir().join(format!(
        "xcr-adv-wal-{tag}-{}-{}.wal",
        std::process::id(),
        SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&dst);
    fs::copy(&src, &dst).unwrap_or_else(|e| panic!("copy WAL {}: {e}", src.display()));
    let ledger = PersistentLedger::open(&dst).expect("replay copied XCRWAL02");
    let _ = fs::remove_file(&dst);
    ledger
}

/// Queries `GetStatus` from any node address (`Testnet` member or `LoneNode`).
fn status_of(addr: SocketAddr) -> Option<NodeStatus> {
    match rpc_call(addr, &NodeRpcRequest::GetStatus, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
        }) => Some(NodeStatus {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator: validator_address,
        }),
        _ => None,
    }
}

/// Waits until every address in `addrs` answers with the exact same `(epoch, finalized_tx_count,
/// state_root)` in a single sweep.
fn wait_for_addrs_agreement(addrs: &[SocketAddr], timeout: Duration) -> NodeStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let states: Vec<Option<NodeStatus>> = addrs.iter().map(|&a| status_of(a)).collect();
        let key = |s: &NodeStatus| (s.epoch, s.finalized_tx_count, s.state_root);
        if let Some(Some(first)) = states.first()
            && states
                .iter()
                .all(|s| s.as_ref().is_some_and(|s| key(s) == key(first)))
        {
            return *first;
        }
        assert!(
            Instant::now() < deadline,
            "addresses {addrs:?} did not agree within {timeout:?}: {:?}",
            states
                .iter()
                .map(|s| s.map(|s| (s.epoch.0, s.finalized_tx_count, s.state_root)))
                .collect::<Vec<_>>()
        );
        thread::sleep(Duration::from_millis(60));
    }
}

/// Submits a 1-RTT `FastTransfer` from `sender` to `to_stealth` with `view_tag` on `via`.
fn send_fast_transfer_to_stealth(
    net: &Testnet,
    sender: &Account,
    to_stealth: Address,
    stealth_view_tag: u8,
    amount: Amount,
    fee: Amount,
    via: usize,
) -> Hash32 {
    let chain = NETWORK.chain_domain();
    let mut kp = account_keypair(&sender.seed);
    let from = kp.address();
    assert_eq!(from, sender.address);
    let nonce = wait_for("read sender account nonce", WAIT, || {
        match rpc_call(
            net.addr(via),
            &NodeRpcRequest::GetAccount { address: from },
            RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::AccountInfo {
                found: true, nonce, ..
            }) => Some(nonce),
            _ => None,
        }
    });
    let (value_commitment, commitment) =
        xcr_consensus::plaintext_fast_transfer_commitment(&from, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&chain, &kind);
    let sig_bytes = if nonce == 0 {
        sign_self_contained(&mut kp, tx_id.as_bytes())
    } else {
        kp.sign(tx_id.as_bytes()).to_bytes()
    };
    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx: Transaction::new(tx_id, kind, sig_bytes),
        value_commitment,
        bulletproof_672: Vec::new(),
    };
    let resp = rpc_call(net.addr(via), &req, Duration::from_secs(15))
        .expect("node answers SubmitBulletproofFastPay");
    assert!(
        matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }),
        "FastTransfer to {to_stealth} was refused on node {via}: {resp:?}"
    );
    tx_id
}

/// Submits a contract op and awaits its receipt (either immediate or after the next seal).
fn submit_and_await_contract(addr: SocketAddr, req: &NodeRpcRequest) -> NodeRpcResponse {
    let resp = rpc_call(addr, req, CONTRACT_SEAL_PATIENCE).expect("node answers contract op");
    match resp {
        NodeRpcResponse::ContractPending { op_id, .. } => {
            wait_for("contract receipt after seal", WAIT, || {
                match rpc_call(
                    addr,
                    &NodeRpcRequest::GetContractReceipt { op_id },
                    RPC_TIMEOUT,
                ) {
                    Ok(NodeRpcResponse::ContractPending { .. }) | Err(_) => None,
                    Ok(final_resp) => Some(final_resp),
                }
            })
        }
        other => other,
    }
}

/// A real Noise-authenticated peer speaking `P2pEncryptedMesh` to a live node.
struct LiveStranger {
    endpoint: DatagramEndpoint,
    identity: PeerIdentity,
    node: SocketAddr,
}

impl LiveStranger {
    fn new(node: SocketAddr) -> Self {
        Self {
            endpoint: DatagramEndpoint::bind_loopback(0x5a88, Duration::from_millis(50))
                .expect("bind stranger UDP endpoint"),
            identity: PeerIdentity::from_seed(os_random_32()),
            node,
        }
    }

    fn network_id() -> Hash32 {
        handshake_network_id(NETWORK.chain_id(), NETWORK.run())
    }

    fn send_handshake(&mut self, packet: &P2pHandshakePacket) {
        self.endpoint
            .send_1rtt_raw(self.node, ChannelTag::P2pHandshake, &packet.encode())
            .expect("send handshake packet");
    }

    fn next_handshake_matching(
        &mut self,
        wait: Duration,
        want: impl Fn(&P2pHandshakePacket) -> bool,
    ) -> Option<P2pHandshakePacket> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src == self.node
                && pkt.frame.channel == ChannelTag::P2pHandshake
                && let Some(hs) = P2pHandshakePacket::decode(&pkt.frame.payload)
                && want(&hs)
            {
                return Some(hs);
            }
        }
        None
    }

    fn cookie(&mut self) -> [u8; 8] {
        if let Some(c) = self.endpoint.peer_cookie(&self.node) {
            return c;
        }
        self.endpoint.request_cookie(self.node).unwrap();
        wait_for("node returns cookie", WAIT, || {
            let _ = self.endpoint.recv_packet();
            self.endpoint.peer_cookie(&self.node)
        })
    }

    fn connect(&mut self) -> SessionCipher {
        let deadline = Instant::now() + WAIT;
        let mut cipher = loop {
            let cookie = self.cookie();
            let (mut state, init) =
                InitiatorHandshake::start(&self.identity, &Self::network_id(), &os_random_32());
            self.send_handshake(&P2pHandshakePacket::Init { cookie, init });
            if let Some(P2pHandshakePacket::Resp(resp)) = self
                .next_handshake_matching(Duration::from_secs(2), |h| {
                    matches!(h, P2pHandshakePacket::Resp(_))
                })
            {
                let flight3 = state.answer(&self.identity, &resp).expect("flight 2 valid");
                self.send_handshake(&P2pHandshakePacket::InitiatorAuth(flight3));
                if let Some(P2pHandshakePacket::ResponderAuth(flight4)) = self
                    .next_handshake_matching(Duration::from_secs(4), |h| {
                        matches!(h, P2pHandshakePacket::ResponderAuth(_))
                    })
                {
                    let (cipher, _) = state
                        .finish(&self.identity, &flight4)
                        .expect("flight 4 valid");
                    break cipher;
                }
            }
            assert!(
                Instant::now() < deadline,
                "could not complete 4-flight Noise handshake with live node {}",
                self.node
            );
        };
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(
                NETWORK.chain_id(),
                NETWORK.run(),
                &NETWORK.genesis_hash(),
            ),
            protocol_version: 1,
            max_known_version: 1,
            build_number: 0,
            feature_bits: 0,
        };
        self.send(&mut cipher, &hello);
        self.next_message(&mut cipher, WAIT, |m| matches!(m, P2pMessage::Hello { .. }))
            .expect("node replies Hello");
        cipher
    }

    fn send(&mut self, cipher: &mut SessionCipher, msg: &P2pMessage) {
        self.endpoint
            .send_1rtt_raw(
                self.node,
                ChannelTag::P2pEncryptedMesh,
                &cipher.seal(&msg.encode()),
            )
            .expect("send encrypted P2P message");
    }

    fn next_message(
        &mut self,
        cipher: &mut SessionCipher,
        wait: Duration,
        want: impl Fn(&P2pMessage) -> bool,
    ) -> Option<P2pMessage> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src != self.node || pkt.frame.channel != ChannelTag::P2pEncryptedMesh {
                continue;
            }
            let Some(msg) = cipher
                .open(&pkt.frame.payload)
                .and_then(|plain| P2pMessage::decode(&plain))
            else {
                continue;
            };
            let msg = match msg {
                P2pMessage::ReliableGossip { payload, .. } => match P2pMessage::decode(&payload) {
                    Some(m) => m,
                    None => continue,
                },
                m => m,
            };
            if want(&msg) {
                return Some(msg);
            }
        }
        None
    }
}

// ============================================================================================== //
// Bitcoin P2P TCP Wire Framing Helpers (Scenario 1)                                              //
// ============================================================================================== //

fn btc_cmd_eq(cmd: &[u8; 12], expected: &[u8]) -> bool {
    expected.len() <= 12
        && &cmd[..expected.len()] == expected
        && cmd[expected.len()..].iter().all(|&b| b == 0)
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(200))
            .max(Duration::from_millis(1));
        stream.set_read_timeout(Some(slice))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_btc_wire_msg(
    stream: &mut TcpStream,
    command: &[u8],
    payload: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
    let n = command.len().min(12);
    hdr[4..4 + n].copy_from_slice(&command[..n]);
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let csum = sha256(&sha256(payload));
    hdr[20..24].copy_from_slice(&csum[..4]);
    let rem = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    stream.set_write_timeout(Some(rem))?;
    stream.write_all(&hdr)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_btc_wire_msg(stream: &mut TcpStream, deadline: Instant) -> io::Result<([u8; 12], Vec<u8>)> {
    let mut hdr = [0u8; 24];
    read_exact_deadline(stream, &mut hdr, deadline)?;
    if hdr[0..4] != BTC_MAINNET_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad Bitcoin magic",
        ));
    }
    let mut cmd = [0u8; 12];
    cmd.copy_from_slice(&hdr[4..16]);
    let len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    if len > MAX_BTC_TEST_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Bitcoin message",
        ));
    }
    let mut payload = vec![0u8; len];
    read_exact_deadline(stream, &mut payload, deadline)?;
    let csum = sha256(&sha256(&payload));
    if csum[..4] != hdr[20..24] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad Bitcoin checksum",
        ));
    }
    Ok((cmd, payload))
}

/// Performs the Bitcoin `:8333` TCP `version`/`verack`/`getheaders`/`headers` exchange against
/// `peer_addr` with a strict wall-clock deadline and extracts the genesis chain candidate via
/// `xcr_p2p::btc_genesis_fetch::genesis_chain_candidate_from_headers_reply`.
fn fetch_btc_headers_over_tcp_with_deadline(
    peer_addr: SocketAddr,
    locator_hash: [u8; 32],
    target_unix: u64,
    max_duration: Duration,
) -> io::Result<xcr_consensus::BitcoinGenesisChainProof> {
    let deadline = Instant::now() + max_duration;
    let mut stream =
        TcpStream::connect_timeout(&peer_addr, max_duration.min(Duration::from_secs(2)))?;

    let mut ver = Vec::with_capacity(86);
    ver.extend_from_slice(&70016i32.to_le_bytes());
    ver.extend_from_slice(&0u64.to_le_bytes());
    ver.extend_from_slice(&(now_unix() as i64).to_le_bytes());
    ver.extend_from_slice(&[0u8; 52]);
    ver.extend_from_slice(&os_random_32()[..8]);
    ver.push(0);
    ver.extend_from_slice(&0i32.to_le_bytes());
    ver.push(0);
    write_btc_wire_msg(&mut stream, b"version", &ver, deadline)?;

    let mut got_verack = false;
    let mut sent_verack = false;
    for _ in 0..32 {
        let (cmd, payload) = read_btc_wire_msg(&mut stream, deadline)?;
        if btc_cmd_eq(&cmd, b"version") {
            write_btc_wire_msg(&mut stream, b"verack", &[], deadline)?;
            sent_verack = true;
        } else if btc_cmd_eq(&cmd, b"verack") {
            got_verack = true;
        } else if btc_cmd_eq(&cmd, b"ping") && payload.len() == 8 {
            let _ = write_btc_wire_msg(&mut stream, b"pong", &payload, deadline);
        }
        if got_verack && sent_verack {
            break;
        }
    }
    if !(got_verack && sent_verack) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete Bitcoin version/verack handshake",
        ));
    }

    let mut gh = Vec::with_capacity(69);
    gh.extend_from_slice(&70016u32.to_le_bytes());
    gh.push(1);
    gh.extend_from_slice(&locator_hash);
    gh.extend_from_slice(&[0u8; 32]);
    write_btc_wire_msg(&mut stream, b"getheaders", &gh, deadline)?;

    for _ in 0..1_024 {
        let (cmd, payload) = read_btc_wire_msg(&mut stream, deadline)?;
        if btc_cmd_eq(&cmd, b"headers") {
            return genesis_chain_candidate_from_headers_reply(&payload, target_unix).ok_or_else(
                || {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Bitcoin headers payload",
                    )
                },
            );
        } else if btc_cmd_eq(&cmd, b"ping") && payload.len() == 8 {
            let _ = write_btc_wire_msg(&mut stream, b"pong", &payload, deadline);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "peer never delivered Bitcoin headers",
    ))
}

fn encode_btc_headers_wire_payload(headers: &[[u8; 80]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + headers.len() * 81);
    assert!(
        headers.len() < 0xfd,
        "varint fits 1 byte for rehearsal chain"
    );
    out.push(headers.len() as u8);
    for h in headers {
        out.extend_from_slice(h);
        out.push(0u8); // tx_count = 0 in Bitcoin P2P `headers` message
    }
    out
}

// ============================================================================================== //
// Scenario 1: Mock Bitcoin `:8333` TCP Peer Auto-Unlock + Slowloris / Oversized Rejection        //
// ============================================================================================== //

#[test]
fn scenario_1_mock_bitcoin_tcp_8333_peer_auto_unlock_and_slowloris_rejection() {
    let expected_proof = VerifiableGenesisBeacon::devnet_rehearsal_genesis_proof();
    let expected_headers = expected_proof.headers.clone();
    let locator_hash: [u8; 32] = expected_headers[0][4..36].try_into().unwrap();

    // 1. Slowloris stalled TCP peer (trickles 1 byte every 50 ms) MUST abort within bounded timeout.
    let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris TCP mock");
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_server = thread::spawn(move || {
        let Ok((mut stream, _)) = slow_listener.accept() else {
            return;
        };
        let _ = read_btc_wire_msg(&mut stream, Instant::now() + Duration::from_secs(2));
        for _ in 0..25 {
            if stream.write_all(&[BTC_MAINNET_MAGIC[0]]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let t0 = Instant::now();
    let slow_res = fetch_btc_headers_over_tcp_with_deadline(
        slow_addr,
        locator_hash,
        DEVNET_REHEARSAL_GENESIS_UNIX,
        Duration::from_millis(220),
    );
    assert!(slow_res.is_err(), "Slowloris peer must be rejected");
    assert!(
        t0.elapsed() < Duration::from_millis(1_000),
        "Slowloris peer must abort within bounded wall-clock deadline (took {:?})",
        t0.elapsed()
    );
    let _ = slow_server.join();

    // 2. Oversized 4 MiB rogue Bitcoin peer MUST be rejected before allocation.
    let huge_listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized TCP mock");
    let huge_addr = huge_listener.local_addr().unwrap();
    let huge_server = thread::spawn(move || {
        let Ok((mut stream, _)) = huge_listener.accept() else {
            return;
        };
        let _ = read_btc_wire_msg(&mut stream, Instant::now() + Duration::from_secs(2));
        let mut bad_hdr = [0u8; 24];
        bad_hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
        bad_hdr[4..11].copy_from_slice(b"headers");
        bad_hdr[16..20].copy_from_slice(&(4 * 1024 * 1024u32).to_le_bytes());
        let _ = stream.write_all(&bad_hdr);
    });
    let huge_res = fetch_btc_headers_over_tcp_with_deadline(
        huge_addr,
        locator_hash,
        DEVNET_REHEARSAL_GENESIS_UNIX,
        Duration::from_secs(2),
    );
    assert!(
        huge_res.is_err(),
        "oversized 4 MiB headers msg must fail closed"
    );
    let _ = huge_server.join();

    // 3. Honest Mock Bitcoin `:8333` TCP Peer serving `version`/`verack`/chatter/`ping`/`headers`.
    let mock_listener = TcpListener::bind("127.0.0.1:0").expect("bind honest mock BTC TCP peer");
    let mock_addr = mock_listener.local_addr().unwrap();
    let server_headers = expected_headers.clone();
    let server_locator = locator_hash;
    let mock_server = thread::spawn(move || {
        let (mut stream, _) = mock_listener.accept().expect("accept BTC client");
        let deadline = Instant::now() + Duration::from_secs(5);
        let (cmd, _) = read_btc_wire_msg(&mut stream, deadline).expect("read client version");
        assert!(btc_cmd_eq(&cmd, b"version"));
        write_btc_wire_msg(&mut stream, b"version", &[0u8; 86], deadline).expect("send version");
        write_btc_wire_msg(&mut stream, b"verack", &[], deadline).expect("send verack");

        let (cmd2, _) = read_btc_wire_msg(&mut stream, deadline).expect("read client verack");
        assert!(btc_cmd_eq(&cmd2, b"verack"));
        let (cmd3, gh_payload) =
            read_btc_wire_msg(&mut stream, deadline).expect("read client getheaders");
        assert!(btc_cmd_eq(&cmd3, b"getheaders"));
        assert!(gh_payload.len() >= 37);
        assert_eq!(&gh_payload[5..37], &server_locator);

        // Send 20 chatter messages + 2 pings before `headers`.
        for i in 0..20u8 {
            write_btc_wire_msg(&mut stream, b"inv", &[i; 8], deadline).expect("send inv");
        }
        write_btc_wire_msg(&mut stream, b"ping", &[0x11; 8], deadline).expect("send ping 1");
        write_btc_wire_msg(&mut stream, b"ping", &[0x22; 8], deadline).expect("send ping 2");
        let headers_wire = encode_btc_headers_wire_payload(&server_headers);
        write_btc_wire_msg(&mut stream, b"headers", &headers_wire, deadline).expect("send headers");

        // Verify client answered pings with pongs.
        let mut pongs = 0usize;
        let pong_deadline = Instant::now() + Duration::from_millis(500);
        while let Ok((c, _)) = read_btc_wire_msg(&mut stream, pong_deadline) {
            if btc_cmd_eq(&c, b"pong") {
                pongs += 1;
                if pongs == 2 {
                    break;
                }
            }
        }
        assert_eq!(pongs, 2, "client must reply pong to both Bitcoin pings");
    });

    let fetched_proof = fetch_btc_headers_over_tcp_with_deadline(
        mock_addr,
        locator_hash,
        DEVNET_REHEARSAL_GENESIS_UNIX,
        Duration::from_secs(5),
    )
    .expect("honest mock Bitcoin TCP peer must deliver valid genesis chain candidate");
    mock_server
        .join()
        .expect("mock BTC TCP server cleanly finished");

    assert_eq!(fetched_proof.headers, expected_proof.headers);
    let (beacon, crossing) =
        VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(now_unix(), &fetched_proof)
            .expect("TCP-fetched Bitcoin header chain must pass full PoW/checkpoint verification");
    assert!(u64::from(crossing.time) >= DEVNET_REHEARSAL_GENESIS_UNIX);
    assert!(!beacon.external_randomness_hex.is_empty());

    // 4. Feed the TCP-fetched Bitcoin headers into a LIVE 3-node devnet standby cluster and prove
    //    live auto-unlock + AnnounceGenesisProof P2P gossip + synchronized Epoch 1 seal!
    let mut cfg = Config::new("btc-tcp-unlock", 3);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 1_200;
    cfg.rehearse_genesis_standby = true;
    let net = Testnet::start(cfg);
    let all = net.all();

    thread::sleep(Duration::from_millis(2_500));
    for &i in &all {
        let st = net.status(i).expect("standby node answers GetStatus");
        assert_eq!(st.epoch.0, 0, "node {i} must stay locked in standby");
        assert!(st.circulating_supply.is_zero());
    }

    xcr_sdk::set_explicit_admin_cookie_path(Some(net.data_dir(0).join("admin.cookie")));
    let rpc_res =
        xcr_wallet::vault::unlock_genesis_with_headers(fetched_proof.headers, net.addr(0));
    xcr_sdk::set_explicit_admin_cookie_path(None);
    assert!(
        matches!(
            rpc_res,
            Ok(NodeRpcResponse::GenesisUnlocked { unlocked: true, .. })
        ),
        "UnlockGenesisWithHeaders with TCP-fetched headers must unlock live cluster: {rpc_res:?}"
    );

    net.wait_for_epoch(&all, 1, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= 1);
    assert!(!agreed.circulating_supply.is_zero());
    for &i in &all {
        assert!(
            net.data_dir(i).join("genesis_headers.bin").is_file(),
            "node {i} must persist verified genesis_headers.bin after gossip unlock"
        );
    }
}

// ============================================================================================== //
// Scenario 2: Live Multi-Node Stealth V3 Gossip/Receive/Claim/Direct-Spend + Dust-Race + Wave>=1 //
// ============================================================================================== //

#[test]
fn scenario_2_multi_node_stealth_v3_gossip_claim_direct_spend_dust_race_and_wave_ge_1() {
    let mut cfg = Config::new("stealth-v3-live", 3);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 1_500;
    let net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    let chain = NETWORK.chain_domain();
    let alice = net.open_account([0xa2; 32], xcr(20), 0);
    let bob_acct = net.open_account([0xb2; 32], xcr(1), 2);
    net.wait_for_balance(&alice.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&bob_acct.address, xcr(1), &all, WAIT);

    let bob_kp = account_keypair(&bob_acct.seed);
    let bob_stealth = StealthKeypair::from_seed(&[0xb3; 32]);
    let ovk = [0x44u8; 32];
    let ovk_receipt = b"invoice-v3-live-soak";
    let (stealth_out, shared_secret, _memo_key) = derive_stealth_output_with_ovk(
        &bob_stealth.meta_address(),
        &[0xe1; 32],
        Some((&ovk, ovk_receipt)),
    )
    .expect("derive V3 stealth output with janus_tag and out_ciphertext");
    assert_ne!(stealth_out.janus_tag, [0u8; 16]);
    assert!(!stealth_out.out_ciphertext.is_empty());
    let ota = stealth_out.one_time_address;

    // 1. Fund `ota` with 5 XCR on Node 0 and announce via `AnnounceStealthOutputV3` on Node 0.
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let _tx1 =
        send_fast_transfer_to_stealth(&net, &alice, ota, stealth_out.view_tag, xcr(5), fee, 0);
    let announce_resp = rpc_call(
        net.addr(0),
        &NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: stealth_out.try_to_bytes().expect("encode StealthOutput"),
            encrypted_memo: b"hello-v3-gossip".to_vec(),
        },
        Duration::from_secs(5),
    )
    .expect("node 0 answers AnnounceStealthOutputV3");
    assert!(
        matches!(announce_resp, NodeRpcResponse::AckStealthAnnounce),
        "AnnounceStealthOutputV3 failed: {announce_resp:?}"
    );

    // 2. Verify BOTH Node 1 AND Node 2 receive `GossipStealthOutputV3` preserving exact
    //    `janus_tag` + `out_ciphertext`!
    for &peer in &[1usize, 2usize] {
        let found = wait_for(
            &format!("node {peer} receives GossipStealthOutputV3 with janus_tag & out_ciphertext"),
            WAIT,
            || {
                let Ok(NodeRpcResponse::StealthOutputsV3 { outputs }) = rpc_call(
                    net.addr(peer),
                    &NodeRpcRequest::GetStealthOutputsV3,
                    RPC_TIMEOUT,
                ) else {
                    return None;
                };
                outputs.into_iter().find(|rec| {
                    rec.0 == ota
                        && rec.6 == stealth_out.janus_tag
                        && rec.7 == stealth_out.out_ciphertext
                })
            },
        );
        assert_eq!(found.1, xcr(5));
        assert_eq!(found.2, stealth_out.ephemeral_pub);
        assert_eq!(found.3, stealth_out.view_tag);
        assert_eq!(found.6, stealth_out.janus_tag);
        assert_eq!(found.7, stealth_out.out_ciphertext);
    }

    // 3. Dust-race top-up (`C-22`): send an additional 0.25 XCR to the SAME `ota` on Node 1
    //    and verify additive commutativity (5.25 XCR) across all 3 nodes before claiming!
    let dust_topup = Amount::from_chips(250).unwrap();
    let expected_ota_total = xcr(5).checked_add(dust_topup).unwrap();
    let _tx2 =
        send_fast_transfer_to_stealth(&net, &alice, ota, stealth_out.view_tag, dust_topup, fee, 1);
    for &peer in &all {
        wait_for(
            &format!("node {peer} reflects 5.25 XCR top-up on ota"),
            WAIT,
            || {
                let Ok(NodeRpcResponse::StealthOutputsV3 { outputs }) = rpc_call(
                    net.addr(peer),
                    &NodeRpcRequest::GetStealthOutputsV3,
                    RPC_TIMEOUT,
                ) else {
                    return None;
                };
                outputs
                    .into_iter()
                    .find(|rec| rec.0 == ota && rec.1 == expected_ota_total)
            },
        );
    }

    // 4. Recipient scans & claims `ota` via `ClaimStealthUtxoV3` on a DIFFERENT node (Node 2)!
    let claim_v3 = bob_stealth.sign_claim(&chain, &ota, &bob_acct.address, &shared_secret);
    let claim_resp = submit_and_await_contract(
        net.addr(2),
        &NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address: ota,
            claimant_account: bob_acct.address,
            claimant_pubkey: bob_kp.public_key(),
            claim_bytes: claim_v3.to_bytes(),
        },
    );
    assert!(
        matches!(
            claim_resp,
            NodeRpcResponse::StealthClaimReceipt { accepted: true, .. }
                | NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "ClaimStealthUtxoV3 on Node 2 was refused: {claim_resp:?}"
    );
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let after_wave0 = net.wait_for_agreement(&all, WAIT);
    let bob_after_wave0 = net
        .balance(&bob_acct.address, 0)
        .expect("bob_acct balance after Wave-0 claim");
    assert!(
        bob_after_wave0 > xcr(6),
        "bob_acct should hold ~6.25 XCR after Wave-0 claim, got {bob_after_wave0:?}"
    );
    for &i in &all {
        assert_eq!(net.balance(&bob_acct.address, i), Some(bob_after_wave0));
    }

    // 5. Wave >= 1 re-funding + live 1-RTT `DirectStealthTransfer` (`C-22`):
    //    Re-fund the SAME `ota` with 2 XCR (Wave 1, after Wave-0 claim nullifier is spent!),
    //    then spend it directly to `carol_ota` via `DirectStealthTransfer` on Node 1!
    let wave1_amount = xcr(2);
    let _tx3 = send_fast_transfer_to_stealth(
        &net,
        &alice,
        ota,
        stealth_out.view_tag,
        wave1_amount,
        fee,
        0,
    );
    // Re-announce `ota` after the Wave-0 seal pruned the spent announcement so scanners on all
    // peers observe the Wave-1 funding via `GetStealthOutputsV3`.
    let wave1_announce = rpc_call(
        net.addr(0),
        &NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: stealth_out.try_to_bytes().expect("encode StealthOutput"),
            encrypted_memo: b"hello-v3-wave1".to_vec(),
        },
        Duration::from_secs(5),
    )
    .expect("node 0 answers Wave-1 AnnounceStealthOutputV3");
    assert!(
        matches!(wave1_announce, NodeRpcResponse::AckStealthAnnounce),
        "Wave-1 AnnounceStealthOutputV3 failed: {wave1_announce:?}"
    );
    for &peer in &all {
        wait_for(
            &format!("node {peer} reflects Wave-1 funding on ota"),
            WAIT,
            || {
                let Ok(NodeRpcResponse::StealthOutputsV3 { outputs }) = rpc_call(
                    net.addr(peer),
                    &NodeRpcRequest::GetStealthOutputsV3,
                    RPC_TIMEOUT,
                ) else {
                    return None;
                };
                outputs
                    .into_iter()
                    .find(|rec| rec.0 == ota && rec.1 == wave1_amount)
            },
        );
    }

    let carol_stealth = StealthKeypair::from_seed(&[0xc5; 32]);
    let (carol_out, _) = derive_stealth_output(&carol_stealth.meta_address(), &[0xc6; 32]).unwrap();
    let direct_fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let direct_pay = wave1_amount.checked_sub(direct_fee).unwrap();
    let cur_epoch = net.epoch(1).expect("node 1 epoch");
    let direct_kind = TransactionKind::DirectStealthTransfer {
        input_one_time_address: ota,
        input_amount: wave1_amount,
        spend_pub: bob_stealth.meta_address().spend_pub,
        stealth_tweak: shared_secret,
        outputs: vec![StealthTransferOutput {
            to_stealth: carol_out.one_time_address,
            stealth_view_tag: carol_out.view_tag,
            amount: direct_pay,
        }],
        fee: direct_fee,
        expires_epoch: EpochId(cur_epoch + 25),
    };
    let direct_id = tx_signing_digest(&chain, &direct_kind);
    let direct_sig = bob_stealth
        .sign_claim(&chain, &ota, &Address(direct_id.0), &shared_secret)
        .to_bytes();
    let direct_tx = Transaction::new(direct_id, direct_kind, direct_sig);
    let direct_resp = rpc_call(
        net.addr(1),
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: direct_tx.clone(),
            value_commitment: xcr_consensus::plain_wire_value_commitment(&direct_tx.id),
            bulletproof_672: Vec::new(),
        },
        Duration::from_secs(15),
    )
    .expect("node 1 answers Wave-1 DirectStealthTransfer");
    assert!(
        matches!(
            direct_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "Wave-1 DirectStealthTransfer was refused: {direct_resp:?}"
    );

    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let final_agreed = net.wait_for_agreement(&all, WAIT);
    assert!(final_agreed.epoch.0 > after_wave0.epoch.0);
    assert_ne!(final_agreed.state_root, Hash32::ZERO);

    // Replay WAL on all 3 nodes and verify exact Wave-0 + Wave-1 nullifiers, Carol's UTXO, and
    // bit-identical `state_merkle_root()`!
    let wave0_null = stealth_claim_nullifier_v1(&ota);
    let wave1_null = stealth_claim_nullifier_v2(&ota, 1);
    let agreed_root = wait_for(
        "all 3 WALs converge with Wave-0 + Wave-1 nullifiers and identical state_root",
        WAIT,
        || {
            let ledgers: Vec<PersistentLedger> = all
                .iter()
                .map(|&i| open_wal_copy(&net.data_dir(i), &format!("s2_n{i}")))
                .collect();
            let r0 = ledgers[0].state_merkle_root();
            let all_match = ledgers.iter().all(|l| {
                l.state_merkle_root() == r0
                    && l.spent_nullifiers.contains(&wave0_null)
                    && l.spent_nullifiers.contains(&wave1_null)
                    && l.stealth_utxos.get(&carol_out.one_time_address) == Some(&direct_pay)
                    && l.stealth_utxos.get(&ota).is_none_or(|amt| amt.is_zero())
            });
            all_match.then_some(r0)
        },
    );
    assert_ne!(agreed_root, Hash32::ZERO);
}

// ============================================================================================== //
// Scenario 3: Live Multi-Node Difficulty Ramp + Restarted + Fresh Snapshot-Synced Convergence    //
// ============================================================================================== //

#[test]
fn scenario_3_live_difficulty_ramp_restart_and_fresh_snapshot_sync_convergence() {
    // 4-node cluster (3 founders seal Epoch 0, node 3 joins and mines into the 4-seat committee)
    // so killing 1 validator leaves 3/4 > 2/3 BFT quorum to continue sealing while node 2 is down.
    let mut cfg = Config::new("diff-ramp-c02", 4);
    cfg.epoch_ms = 1_200;
    let mut net = Testnet::start(cfg);
    let all = net.all();

    // Advance across >= 6 sealed epochs so all 4 validators join the committee and canonical
    // `last_epoch_difficulty_q8` ramps & persists identically.
    net.wait_for_epoch(&all, 6, WAIT);
    let before_restart = net.wait_for_agreement(&all, WAIT);
    let initial_diff_q8 = wait_for(
        "all 4 WALs persist identical last_epoch_difficulty_q8 before restart",
        WAIT,
        || {
            let ledgers: Vec<PersistentLedger> = all
                .iter()
                .map(|&i| open_wal_copy(&net.data_dir(i), &format!("s3_pre_n{i}")))
                .collect();
            let r0 = ledgers[0].state_merkle_root();
            let d0 = ledgers[0].last_epoch_difficulty_q8_opt()?;
            let same = d0 > 0
                && ledgers.iter().all(|l| {
                    l.state_merkle_root() == r0 && l.last_epoch_difficulty_q8_opt() == Some(d0)
                });
            same.then_some(d0)
        },
    );
    assert!(initial_diff_q8 > 0);

    // Kill node 2 mid-run while survivors [0, 1, 3] (3/4 > 2/3 quorum) advance >= 3 more epochs,
    // then restart node 2!
    net.kill(2);
    let survivors = vec![0usize, 1usize, 3usize];
    net.wait_for_epoch(&survivors, before_restart.epoch.0 + 3, WAIT);
    net.restart(2);

    // Join a brand-new 5th node from scratch via WAN snapshot catch-up!
    let fresh = net.start_lone_node("c02-fresh-sync", &[net.addr(0), net.addr(1)]);
    let mut five_addrs: Vec<SocketAddr> = all.iter().map(|&i| net.addr(i)).collect();
    five_addrs.push(fresh.addr);

    // Wait until all 5 nodes catch up, agree, and seal >= 2 additional epochs together!
    let caught_up = wait_for_addrs_agreement(&five_addrs, WAIT);
    assert!(caught_up.epoch.0 >= before_restart.epoch.0 + 3);
    wait_for("all 5 nodes seal 2 more epochs together", WAIT, || {
        let ok = five_addrs
            .iter()
            .all(|&a| status_of(a).is_some_and(|s| s.epoch.0 >= caught_up.epoch.0 + 2));
        ok.then_some(())
    });
    let final_agreed = wait_for_addrs_agreement(&five_addrs, WAIT);
    assert_ne!(final_agreed.state_root, Hash32::ZERO);

    // Verify replayed WAL parity across live node 0, restarted node 2, and freshly synced node 3
    // once all 3 WALs reflect the exact same agreed epoch.
    let dirs = [
        net.data_dir(0),
        net.data_dir(2),
        fresh.data_dir().to_path_buf(),
    ];
    let (diff0, root0) = wait_for(
        "all 3 WALs capture identical difficulty & state_root",
        WAIT,
        || {
            let ledgers: Vec<PersistentLedger> = dirs
                .iter()
                .enumerate()
                .map(|(idx, d)| open_wal_copy(d, &format!("s3_post_{idx}")))
                .collect();
            let r0 = ledgers[0].state_merkle_root();
            let d0 = ledgers[0].last_epoch_difficulty_q8_opt()?;
            let same = ledgers.iter().all(|l| {
                l.state_merkle_root() == r0 && l.last_epoch_difficulty_q8_opt() == Some(d0)
            });
            same.then_some((d0, r0))
        },
    );
    assert!(diff0 > 0);
    assert_ne!(root0, Hash32::ZERO);
}

// ============================================================================================== //
// Scenario 4: 50-Epoch Compaction + Archival + Snapshot Catch-Up Parity (`C-08`, `C-09`)         //
// ============================================================================================== //

#[test]
fn scenario_4_fifty_epoch_compaction_archival_and_snapshot_catchup_parity() {
    let mut cfg = Config::new("compact-50-epochs", 3);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    // Fast 250 ms devnet epochs so 52 real seals complete cleanly in ~20-35 seconds.
    cfg.epoch_ms = 250;
    let net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    // Populate accounts & finalized transactions early (before the Epoch-50 compaction boundary).
    let (alice, alice_addr) = net.new_wallet("c08-alice", [0xc1; 32], 0);
    let (bob, bob_addr) = net.new_wallet("c08-bob", [0xc2; 32], 1);
    let _carol = net.open_account([0xc3; 32], xcr(5), 2);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);
    net.wait_for_balance(&bob_addr, xcr(20), &all, WAIT);

    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    for (w, tag, via) in [
        (&alice, "compact-pay-1", 0usize),
        (&bob, "compact-pay-2", 1usize),
    ] {
        let resp = net
            .pay(w, &recipient(tag), xcr(1), fee, via)
            .expect("pre-compaction payment answered");
        assert!(
            matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }),
            "pre-compaction payment refused: {resp:?}"
        );
    }

    // Snapshot WAL byte size around Epoch 44 (just BEFORE the Epoch-50 `compact_checkpoint_streaming`
    // trigger at `sealed_epoch.0.is_multiple_of(50)`!).
    net.wait_for_epoch(&all, 44, Duration::from_secs(180));
    let pre_compact_wal_len = fs::metadata(net.data_dir(0).join("credit.wal"))
        .expect("stat credit.wal before Epoch 50")
        .len();

    // Advance past Epoch 50 so `compact_checkpoint_streaming()` executes on disk on all 3 nodes!
    net.wait_for_epoch(&all, 51, Duration::from_secs(180));
    let post_compact_agreed = net.wait_for_agreement(&all, WAIT);
    assert!(post_compact_agreed.epoch.0 >= 51);
    assert!(post_compact_agreed.finalized_tx_count >= 2);

    // Verify real on-disk WAL compaction took place (WAL stays valid XCRWAL02 and shrank/rewrote
    // its incremental history into a compact checkpoint snapshot).
    let post_compact_bytes =
        fs::read(net.data_dir(0).join("credit.wal")).expect("read compacted credit.wal");
    assert!(post_compact_bytes.starts_with(b"XCRWAL02"));
    assert!(
        (post_compact_bytes.len() as u64) < pre_compact_wal_len,
        "expected Epoch-50 streaming compaction to shrink credit.wal (before={pre_compact_wal_len} B, after={} B)",
        post_compact_bytes.len()
    );

    // Join a brand-new 4th node AFTER Epoch 50 compaction via live WAN snapshot sync!
    let fresh = net.start_lone_node("post-compact-joiner", &[net.addr(0), net.addr(1)]);
    let mut four_addrs: Vec<SocketAddr> = all.iter().map(|&i| net.addr(i)).collect();
    four_addrs.push(fresh.addr);
    let four_agreed = wait_for_addrs_agreement(&four_addrs, WAIT);
    assert!(four_agreed.epoch.0 >= 51);

    // Compare replayed WALs from compacted live Node 0 vs freshly snapshot-synced 4th node at a
    // matching state_root, asserting bit-exact parity of state_merkle_root(), AccountIndexRegistry,
    // pq_pool_recent_roots FIFO order, finalized_tx_order, and last_epoch_difficulty_q8!
    let (l_live, l_fresh) = wait_for(
        "live and freshly synced WALs match at same state_root",
        WAIT,
        || {
            let a = open_wal_copy(&net.data_dir(0), "s4_live");
            let b = open_wal_copy(fresh.data_dir(), "s4_fresh");
            (a.state_merkle_root() == b.state_merkle_root()
                && a.seal_clock.is_some_and(|c| c.epoch.0 >= 51))
            .then_some((a, b))
        },
    );
    assert_eq!(l_live.state_merkle_root(), l_fresh.state_merkle_root());
    assert_eq!(l_live.account_index, l_fresh.account_index);
    assert_eq!(l_live.pq_pool_recent_roots, l_fresh.pq_pool_recent_roots);
    assert_eq!(
        l_live.finalized_tx_order.iter().collect::<Vec<_>>(),
        l_fresh.finalized_tx_order.iter().collect::<Vec<_>>(),
        "finalized_tx_order must match bit-for-bit across compaction & snapshot catch-up"
    );
    assert_eq!(
        l_live.last_epoch_difficulty_q8_opt(),
        l_fresh.last_epoch_difficulty_q8_opt()
    );
    assert_eq!(l_live.accounts.len(), l_fresh.accounts.len());
}

// ============================================================================================== //
// Scenario 5: Live Multi-Node Byzantine Attack Suite (`C-04`, `C-05`, `C-06`, `C-25`)            //
// ============================================================================================== //

#[test]
fn scenario_5_live_multi_node_byzantine_attack_suite() {
    // 4-node cluster using canonical 3-founder genesis boot so node 3 catches up and joins cleanly.
    let mut cfg = Config::new("byzantine-suite", 4);
    cfg.epoch_ms = 1_500;
    let net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    let chain = NETWORK.chain_domain();

    // (a) `C-04`: 5+ BFT DAG Equivocations — verify BOTH protocol-level DagOrderVotePool rejects
    //     all conflicting votes from a Byzantine committee validator while honest 3-of-4 reaches
    //     quorum, AND flood the live 4-node cluster over P2pEncryptedMesh with 10 conflicting
    //     DagOrderVote messages without stalling liveness!
    {
        let mut vals: Vec<Keypair> = (1..=4u8)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x40 + i; 32]))
            .collect();
        let comm = QuorumCommittee::new(
            EpochId(7),
            vals.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 50,
                })
                .collect(),
        );
        let mut pool = DagOrderVotePool::new(EpochId(7));
        let mk_vote = |kp: &mut Keypair, anchor: Hash32, digest: Hash32| {
            let msg = dag_order_vote_message(&chain, EpochId(7), 0, anchor, digest);
            DagOrderVote {
                epoch: EpochId(7),
                wave: 0,
                anchor_id: anchor,
                batch_digest: digest,
                validator: kp.address(),
                signature: kp.sign(msg.as_bytes()).to_bytes(),
            }
        };
        assert_eq!(
            pool.ingest_vote(
                &chain,
                &comm,
                mk_vote(&mut vals[0], Hash32([1; 32]), Hash32([1; 32]))
            ),
            DagOrderVoteIngestOutcome::Accepted
        );
        for k in 2..=12u8 {
            assert_eq!(
                pool.ingest_vote(
                    &chain,
                    &comm,
                    mk_vote(&mut vals[0], Hash32([k; 32]), Hash32([k; 32]))
                ),
                DagOrderVoteIngestOutcome::Equivocation
            );
        }
        for kp in &mut vals[1..4] {
            assert_eq!(
                pool.ingest_vote(
                    &chain,
                    &comm,
                    mk_vote(kp, Hash32([0xee; 32]), Hash32([0xdd; 32]))
                ),
                DagOrderVoteIngestOutcome::Accepted
            );
        }
        assert_eq!(
            pool.bucket_weight(0, Hash32([0xee; 32]), Hash32([0xdd; 32])),
            300
        );
    }
    let mut byz = LiveStranger::new(net.addr(0));
    let mut byz_cipher = byz.connect();
    let cur_ep = EpochId(net.epoch(0).unwrap());
    for k in 0..10u8 {
        let anchor = Hash32([0x80 + k; 32]);
        let digest = Hash32([0x90 + k; 32]);
        let msg = dag_order_vote_message(&chain, cur_ep, 0, anchor, digest);
        let sig = byz
            .identity
            .validator_keypair_mut()
            .sign(msg.as_bytes())
            .to_bytes();
        byz.send(
            &mut byz_cipher,
            &P2pMessage::BftDagOrderVote {
                vote: DagOrderVote {
                    epoch: cur_ep,
                    wave: 0,
                    anchor_id: anchor,
                    batch_digest: digest,
                    validator: byz.identity.address(),
                    signature: sig,
                },
            },
        );
    }

    // (b) `C-06`: 256+ Uncertified / Invalid-Signature Op Censorship Attempt on Node 0 while
    //     honest user opens an Account and sends a payment on Node 1!
    let mut forged_send_count = 0usize;
    let (_, _, bad_sig) = sign_account_registration(
        &chain,
        &[0xff; 32],
        DEFAULT_ACCOUNT_DAILY_LIMIT,
        Amount::ZERO,
    );
    let spam_sock = UdpSocket::bind("127.0.0.1:0").expect("bind spam socket");
    for i in 0..260u32 {
        let mut s = [0u8; 32];
        s[..4].copy_from_slice(&i.to_le_bytes());
        s[4] = 0xEE;
        let (addr, pk, _) =
            sign_account_registration(&chain, &s, DEFAULT_ACCOUNT_DAILY_LIMIT, Amount::ZERO);
        let forged_req = NodeRpcRequest::RegisterAccount {
            address: addr,
            public_key: pk,
            grant_from_miner: Amount::ZERO,
            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            signature: bad_sig.clone(), // invalid signature for `addr`!
        };
        let pkt = xcr_p2p::Xq02Header {
            connection_id: 0xDEAD,
            packet_number: u64::from(i) + 1,
            frame: xcr_p2p::WireFrame {
                channel: ChannelTag::ClientRpcRequest,
                payload: forged_req.encode(),
            },
        }
        .encode();
        let _ = spam_sock.send_to(&pkt, net.addr(0));
        forged_send_count += 1;
    }
    assert_eq!(forged_send_count, 260);

    // Honest account registration + funded setup on Node 1 MUST still succeed cleanly!
    let alice = net.open_account([0xd1; 32], xcr(20), 1);
    let claimant_a = net.open_account([0xd2; 32], xcr(1), 2);
    let claimant_b = net.open_account([0xd3; 32], xcr(1), 3);
    net.wait_for_balance(&alice.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&claimant_a.address, xcr(1), &all, WAIT);
    net.wait_for_balance(&claimant_b.address, xcr(1), &all, WAIT);

    // (c) `C-05`: Duplicate Stealth Claim in the SAME DAG Wave — fund `ota` with 3 XCR, then
    //     submit TWO competing valid `ClaimStealthUtxoV3` ops simultaneously to Node 0 and Node 2!
    let target_stealth = StealthKeypair::from_seed(&[0xd4; 32]);
    let (target_out, target_ss) =
        derive_stealth_output(&target_stealth.meta_address(), &[0xd5; 32]).unwrap();
    let ota = target_out.one_time_address;
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let _ = send_fast_transfer_to_stealth(&net, &alice, ota, target_out.view_tag, xcr(3), fee, 1);

    // Wait for a fresh epoch boundary so both competing claims land inside the SAME epoch wave!
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let kp_a = account_keypair(&claimant_a.seed);
    let kp_b = account_keypair(&claimant_b.seed);
    let claim_a = target_stealth.sign_claim(&chain, &ota, &claimant_a.address, &target_ss);
    let claim_b = target_stealth.sign_claim(&chain, &ota, &claimant_b.address, &target_ss);
    let req_a = NodeRpcRequest::ClaimStealthUtxoV3 {
        one_time_address: ota,
        claimant_account: claimant_a.address,
        claimant_pubkey: kp_a.public_key(),
        claim_bytes: claim_a.to_bytes(),
    };
    let req_b = NodeRpcRequest::ClaimStealthUtxoV3 {
        one_time_address: ota,
        claimant_account: claimant_b.address,
        claimant_pubkey: kp_b.public_key(),
        claim_bytes: claim_b.to_bytes(),
    };
    let addr0 = net.addr(0);
    let addr2 = net.addr(2);
    let h_a = thread::spawn(move || rpc_call(addr0, &req_a, CONTRACT_SEAL_PATIENCE));
    let h_b = thread::spawn(move || rpc_call(addr2, &req_b, CONTRACT_SEAL_PATIENCE));
    let _ = h_a.join();
    let _ = h_b.join();

    // Cluster must reconcile duplicate claim with ZERO seal deadlock and advance cleanly!
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    let post_dup = net.wait_for_agreement(&all, WAIT);
    assert_ne!(post_dup.state_root, Hash32::ZERO);
    let bal_a = net.balance(&claimant_a.address, 0).unwrap();
    let bal_b = net.balance(&claimant_b.address, 0).unwrap();
    let a_won = bal_a > xcr(1);
    let b_won = bal_b > xcr(1);
    assert!(
        a_won ^ b_won,
        "exactly ONE competing stealth claim must succeed (bal_a={bal_a:?}, bal_b={bal_b:?})"
    );
    for &i in &all {
        assert_eq!(net.balance(&claimant_a.address, i), Some(bal_a));
        assert_eq!(net.balance(&claimant_b.address, i), Some(bal_b));
    }

    // (d) `C-25`: Mirror-Sync Page Poisoning Quarantine — start a fresh lone node seeded with
    //     honest Node 0, have a rogue Stranger connect and push poisoned `SyncChunkResponse` pages,
    //     and assert the lone node refuses/quarantines the rogue sync and still converges to the
    //     exact honest 4-node cluster state!
    let victim = net.start_lone_node("c25-mirror-victim", &[net.addr(0), net.addr(1)]);
    let mut poisoner = LiveStranger::new(victim.addr);
    let mut poison_cipher = poisoner.connect();
    let fake_kp = account_keypair(&os_random_32());
    let poisoned_items = vec![
        SyncItem::Header {
            active_epoch: EpochId(9_999),
            settled_epoch: EpochId(9_998),
            active_epoch_seed: Hash32(os_random_32()),
            circulating_supply: xcr(999_999),
            total_burned: Amount::ZERO,
            endurance_balance: Amount::ZERO,
            unsettled_fee_bits: 0,
            seal_time_unix: now_unix(),
        },
        SyncItem::Account {
            address: fake_kp.address(),
            public_key: fake_kp.public_key(),
            state: AccountState::new(xcr(999_999), DEFAULT_ACCOUNT_DAILY_LIMIT),
        },
        SyncItem::SealBody {
            epoch: EpochId(9_998),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
        },
    ];
    poisoner.send(
        &mut poison_cipher,
        &P2pMessage::SyncChunkResponse {
            snapshot_id: 0xBAD5_11C0,
            page: 0,
            total_pages: 1,
            items: poisoned_items,
        },
    );

    // Despite the poisoned sync injection, `victim` MUST reject the fake account and converge
    // bit-identically with the honest 4-node cluster!
    let mut five_addrs: Vec<SocketAddr> = all.iter().map(|&i| net.addr(i)).collect();
    five_addrs.push(victim.addr);
    let synced = wait_for_addrs_agreement(&five_addrs, WAIT);
    assert!(synced.epoch.0 < 9_999);
    let fake_lookup = rpc_call(
        victim.addr,
        &NodeRpcRequest::GetAccount {
            address: fake_kp.address(),
        },
        RPC_TIMEOUT,
    );
    assert!(
        matches!(
            fake_lookup,
            Ok(NodeRpcResponse::AccountInfo { found: false, .. })
        ),
        "poisoned mirror account must never be adopted: {fake_lookup:?}"
    );
}

// ============================================================================================== //
// Scenario 6: Live Crashing Swapped-Binary Self-Update Rollback (`C-27`)                         //
// ============================================================================================== //

#[test]
fn scenario_6_live_crashing_swapped_binary_self_update_rollback_c27() {
    let target = PlatformTarget::current().expect("current platform target must be supported");
    let scratch = TempDir::new("c27-live-rollback");
    let data_dir = scratch.path().join("node-data");
    xcr_secrets::create_owner_only_dir(&data_dir).expect("create owner-only node data_dir");

    // Copy the REAL compiled native OS executable (`xcr-testnet-node`) as the installed good binary.
    let real_bin = node_binary();
    let good_bytes = fs::read(real_bin).expect("read compiled xcr-testnet-node binary");
    assert!(
        good_bytes.len() + 64 <= xcr_release::MAX_NODE_RELEASE_BINARY_BYTES,
        "test binary ({} B) exceeds MAX_NODE_RELEASE_BINARY_BYTES ({})",
        good_bytes.len(),
        xcr_release::MAX_NODE_RELEASE_BINARY_BYTES
    );

    let exe_name = if cfg!(windows) {
        "xcr-live-node.exe"
    } else {
        "xcr-live-node"
    };
    let live_exe = scratch.path().join(exe_name);
    fs::write(&live_exe, &good_bytes).expect("install initial good executable");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&live_exe, fs::Permissions::from_mode(0o755))
            .expect("chmod +x live_exe");
    }

    // Create a distinct, runnable OS executable for the faulty upgrade by appending a harmless
    // trailing overlay marker (valid on both Windows PE and Unix ELF/Mach-O images, distinct SHA-256).
    let mut crashing_bytes = good_bytes.clone();
    crashing_bytes.extend_from_slice(b"\nXCR_C27_CRASHING_BUILD_MARKER_42\n");
    assert_ne!(sha256(&good_bytes), sha256(&crashing_bytes));

    // Mint a REAL 5-gate `MaySwapBinary` capability token over `crashing_bytes`.
    let rel_seed = [0x79u8; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let proto_ver = rules.max_known_version();
    let bad_build = xcr_primitives::BUILD_NUMBER.saturating_add(9_042);

    let art = NodeBinaryArtifact::from_binary(target, &crashing_bytes, None)
        .expect("build release artifact for real native executable");
    let tree = BinaryChunkTree::build(&crashing_bytes).expect("build BinaryChunkTree");
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{bad_build}.0"),
        bad_build,
        proto_ver,
        1,
        Some(120),
        10,
        "C-27 live crashing OS child executable rollback test",
        vec![art],
    )
    .expect("sign NodeReleaseManifest");

    let mut assembler = SwarmChunkAssembler::from_node_manifest(&manifest, &authority, target)
        .expect("init SwarmChunkAssembler");
    for idx in 0..tree.total_chunks() {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(crashing_bytes.len());
        let proof = tree.prove(idx).expect("chunk proof");
        assembler
            .ingest_chunk(idx, crashing_bytes[start..end].to_vec(), &proof)
            .expect("ingest verified chunk");
    }
    assert!(assembler.is_complete());

    let self_check_stdout = format_self_check_ok(&manifest.version, bad_build);
    let challenge = Hash32([0x42; 32]);
    let constitution_lines = node_money_report(&challenge);
    let mut expected_checkpoints = Vec::with_capacity(MIN_SHADOW_SEALS as usize);
    let mut observed_shadow_lines = vec![format_shadow_alive(1)];
    for i in 0..MIN_SHADOW_SEALS {
        let cp = ShadowCheckpointLine {
            epoch: 21 + i,
            state_root: Hash32([0x10 + i as u8; 32]),
            circulating_bits: 2_000_000 + u128::from(i),
            burned_bits: 100,
            pool_bits: 100_000,
            pockets_bits: 1_800_000,
            stealth_bits: 100_000,
            archived_bits: 0,
        };
        observed_shadow_lines.push(format_shadow_checkpoint(&cp));
        expected_checkpoints.push(cp);
    }
    let conduct = TrialConductGate::default();
    let shadow_evidence = ShadowReplayEvidence {
        constitution_challenge: challenge,
        own_constitution_report_lines: &constitution_lines,
        constitution_report_lines: &constitution_lines,
        expected_checkpoints: &expected_checkpoints,
        observed_shadow_lines: &observed_shadow_lines,
        trial_conduct: &conduct,
    };

    let compute_window = SealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    let signals = ReleaseSignalTally::default();
    let local_address = Address([0x66; 32]);
    let unlock_epoch = 100u64;
    let install_ctx = ReleaseInstallContext {
        network: NetworkProfile::LocalDevnet,
        current_epoch: EpochId(unlock_epoch),
        authority: &authority,
        phase: ReleaseAuthorityPhase::Keyholders,
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &compute_window,
        signals: &signals,
        backed_since_epoch: None,
        current_rules: &rules,
        candidate_rules: None,
        candidate_rule_entries: None,
        last_authority_activity_epoch: Some(EpochId(10)),
        compact_compute_window: None,
    };
    let announced_unix = 1_800_000_000u64;
    let notice_secs = 86_400u64;
    let window_secs = 7_200u64;
    let now_unix_swap = announced_unix + notice_secs + window_secs;
    let rollout_gate = NoticePeriodAndRolloutGate::new(
        announced_unix,
        notice_secs,
        window_secs,
        Some(now_unix_swap),
    );
    let token = authorize_binary_swap(
        &manifest,
        &install_ctx,
        &rollout_gate,
        &local_address,
        now_unix_swap,
        target,
        &assembler,
        &self_check_stdout,
        &shadow_evidence,
    )
    .expect("5-gate authorize_binary_swap must mint MaySwapBinary");

    // Atomically swap `crashing_bytes` into `live_exe` (backing up `good_bytes` to `.prev`).
    install_authorized_executable(&token, &live_exe, &data_dir)
        .expect("install_authorized_executable via MaySwapBinary");
    assert_eq!(
        fs::read(&live_exe).expect("read swapped live_exe"),
        crashing_bytes
    );

    // Boot 1 & Boot 2: Spawn the REAL swapped OS child executable; each boot runs
    // `check_startup_boot_watchdog_path` and then immediately crashes with exit code `42`!
    for boot_num in 1..=2u8 {
        let out = Command::new(&live_exe)
            .args(["--boot-watchdog-test", &data_dir.display().to_string()])
            .env("XCR_TESTNET_CRASH_EXIT_CODE", "42")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("spawn crashing OS child on boot {boot_num}: {e}"));
        assert_eq!(
            out.status.code(),
            Some(42),
            "swapped crashing binary boot {boot_num} must exit with code 42, got {} (stderr={})",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Boot 3: Next boot runs `check_startup_boot_watchdog_path` inside the REAL OS child process
    // itself, detects the 2-crash loop BEFORE any crash point, atomically restores `.prev` over
    // `live_exe`, and durably quarantines `bad_build` in `releases/rolled_back.txt`!
    let boot3 = Command::new(&live_exe)
        .args(["--boot-watchdog-test", &data_dir.display().to_string()])
        .env("XCR_TESTNET_CRASH_EXIT_CODE", "42")
        .stdin(Stdio::null())
        .output()
        .expect("spawn Boot 3 watchdog rollback child");
    let boot3_stdout = String::from_utf8_lossy(&boot3.stdout);
    assert!(
        boot3.status.success() && boot3_stdout.contains("WATCHDOG_ROLLED_BACK"),
        "Boot 3 must trigger automatic rollback via check_startup_boot_watchdog_path: status={}, stdout={boot3_stdout:?}, stderr={:?}",
        boot3.status,
        String::from_utf8_lossy(&boot3.stderr)
    );

    // Verify `.prev` (`good_bytes`) was atomically restored byte-for-byte over `live_exe`!
    assert_eq!(
        fs::read(&live_exe).expect("read restored live_exe"),
        good_bytes,
        "live_exe must be atomically restored to previous good executable bytes"
    );
    assert!(
        !data_dir.join("update_boot_guard.txt").exists(),
        "update_boot_guard.txt must be cleared after rollback"
    );

    // Verify permanent durable quarantine in `releases/rolled_back.txt`!
    let rolled_back_path = data_dir.join("releases").join("rolled_back.txt");
    let rolled_back_txt =
        fs::read_to_string(&rolled_back_path).expect("releases/rolled_back.txt must exist");
    assert!(
        rolled_back_txt
            .lines()
            .any(|l| l.trim() == bad_build.to_string()),
        "releases/rolled_back.txt must record crashed build {bad_build}: {rolled_back_txt:?}"
    );

    // Reopen `NodeSwarmUpdater` and prove `authorize_swap` permanently refuses to reinstall `bad_build`!
    let mut updater =
        NodeSwarmUpdater::open(data_dir, local_address, AutoUpdateMode::Canary, authority)
            .with_network(NetworkProfile::LocalDevnet);
    assert!(
        updater.rolled_back_builds().contains(&bad_build),
        "NodeSwarmUpdater must load quarantined build {bad_build} from releases/rolled_back.txt"
    );
    let _ = updater.ingest_manifest(&manifest.to_manifest_text(), unlock_epoch);
    assert!(
        matches!(
            updater.authorize_swap(bad_build, unlock_epoch, &rules),
            Err(SwapAuthorizationError::TrialConductNotHealthy(_))
        ),
        "NodeSwarmUpdater::authorize_swap must permanently refuse rolled-back build {bad_build}"
    );
}
