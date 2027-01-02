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

//! End-to-end live daemon parity tests proving `xcr-wallet::stage2` + `xcr-cli` wire formats pass
//! `xcr-ledger-executor`'s hardened Stage-2 verification gates over real UDP:
//! - `RB1-MED-02`: `UpsertAgentQuotaPolicy` (`tag 109`) salted register -> revoke -> re-register ->
//!   re-revoke at the exact same standard fee without nullifier collisions.
//! - `RB1-CRIT-01`: `ClearBatchAuction` (`tag 107`) signed `SignedBatchAuctionOrder` clearing and
//!   fail-closed rejection of raw unsigned 113-byte orders.
//! - `RB1-CRIT-03`: `SubmitBatchAuctionCommit` (`tag 105`) canonical chain-bound `commit_id` and
//!   `RevealBatchAuctionOrder` (`tag 106`) atomic bond refund.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::stage2::{
    cli_clear_batch_auction, cli_reveal_batch_auction_order, cli_revoke_agent_quota_policy,
    cli_sign_batch_auction_order, cli_submit_batch_auction_commit, cli_upsert_agent_quota_policy,
};
use xcr_cli::{
    WalletFile, cli_get_balance, cli_get_status, cli_init_wallet, cli_issue_token_with_seed,
    cli_list_tokens, cli_shutdown_daemon,
};
use xcr_consensus::NetworkProfile;
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_contracts::tokens::TokenIssue;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_STAGE2_PARITY_DATADIR";

struct Daemon {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Daemon {
    fn shutdown(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn run_as_child_daemon() -> bool {
    let Ok(dir) = env::var(CHILD_DAEMON_ENV) else {
        return false;
    };
    run_mesh_peer(MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        // 2-second epoch interval gives deterministic headroom for commit/reveal wave alignment.
        epoch_interval: Duration::from_secs(2),
        rules: None,
    })
    .expect("child stage2 parity daemon");
    true
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> Daemon {
    xcr_cli::set_cli_network(NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child daemon");
    let stdout = child.stdout.take().unwrap();
    let mut d = Daemon {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            d.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            d._stdout = Some(reader);
            return d;
        }
    }
}

fn wait_for_fresh_epoch(node: SocketAddr) -> u64 {
    let start_epoch = match cli_get_status(node).unwrap() {
        NodeRpcResponse::Status { epoch, .. } => epoch.0,
        other => panic!("unexpected GetStatus: {other:?}"),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(NodeRpcResponse::Status { epoch, .. }) = cli_get_status(node)
            && epoch.0 > start_epoch
        {
            return epoch.0;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("daemon epoch did not advance from {start_epoch}");
}

fn temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    xcr_crypto::os_random_fill(&mut rnd);
    let n = u64::from_le_bytes(rnd);
    let dir = std::env::temp_dir().join(format!(
        "xcr_cli_stage2_parity_{label}_{}_{n:016x}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn init_funded_wallet(
    dir: &Path,
    name: &str,
    seed_byte: u8,
    node: SocketAddr,
) -> (WalletFile, Address, [u8; 32]) {
    let wf = WalletFile::new(dir.join(format!("{name}.wallet")));
    let (addr, resp) = cli_init_wallet(&wf, [seed_byte; 32], node).unwrap();
    assert!(matches!(
        resp,
        NodeRpcResponse::AccountInfo { found: true, .. }
    ));
    let net_seed = xcr_cli::cli_keys_seed(&[seed_byte; 32]);
    (wf, addr, net_seed)
}

fn token_balance(wf: &WalletFile, asset: &Hash32, node: SocketAddr) -> u64 {
    cli_list_tokens(Some(wf), node)
        .unwrap()
        .into_iter()
        .find(|a| &a.0 == asset)
        .map_or(0, |a| a.4)
}

fn xcr_balance(wf: &WalletFile, node: SocketAddr) -> Amount {
    match cli_get_balance(wf, node).unwrap().1 {
        NodeRpcResponse::AccountInfo { balance, .. } => balance,
        other => panic!("unexpected AccountInfo: {other:?}"),
    }
}

fn issue_token(bob_seed: &[u8; 32], salt_byte: u8, node: SocketAddr) -> Hash32 {
    let issue_fee = Amount::from_bits(MIN_BASE_FEE_BITS * 12);
    let issue_salt = [salt_byte; 16];
    let asset_id = TokenIssue::sign_new(
        &xcr_cli::cli_chain(),
        bob_seed,
        "CRX",
        10_000,
        0,
        issue_fee,
        issue_salt,
    )
    .unwrap()
    .asset_id;
    let issue_resp = cli_issue_token_with_seed(bob_seed, "CRX", 10_000, issue_salt, node).unwrap();
    assert!(
        matches!(
            issue_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "token issue refused: {issue_resp:?}"
    );
    asset_id
}

#[test]
fn stage2_salted_agent_quota_live_parity() {
    if run_as_child_daemon() {
        return;
    }
    let dir = temp_dir("agent_quota");
    let data_dir = dir.join("node");
    let daemon = spawn_daemon("stage2_salted_agent_quota_live_parity", &data_dir);
    let node = daemon.addr;

    let (alice_wf, _alice_addr, _) = init_funded_wallet(&dir, "alice", 0xA5, node);
    let (_bob_wf, bob_addr, _) = init_funded_wallet(&dir, "bob", 0xB6, node);
    let agent_kp = xcr_sdk::account_keypair(&[0xC7; 32]);

    // --- RB1-MED-02: `UpsertAgentQuotaPolicy` (tag 109) Register -> Revoke x2 at standard fee ---
    let standard_fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let policy = AgentQuotaPolicy {
        agent_key: agent_kp.public_key(),
        max_bits_per_epoch: 1_000_000,
        max_bits_per_tx: 500_000,
        allowed_recipients: vec![bob_addr],
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    for (round, salt_base) in [(1u8, 0x11u8), (2u8, 0x22u8)] {
        let reg_resp =
            cli_upsert_agent_quota_policy(&alice_wf, &policy, standard_fee, [salt_base; 16], node)
                .unwrap();
        assert!(
            matches!(
                reg_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ),
            "round {round} AgentQuotaPolicy register refused: {reg_resp:?}"
        );
        let rev_resp = cli_revoke_agent_quota_policy(
            &alice_wf,
            agent_kp.public_key(),
            standard_fee,
            [salt_base.wrapping_add(0x80); 16],
            node,
        )
        .unwrap();
        assert!(
            matches!(
                rev_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ),
            "round {round} AgentQuotaPolicy revoke refused: {rev_resp:?}"
        );
    }

    daemon.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stage2_signed_clear_live_parity() {
    if run_as_child_daemon() {
        return;
    }
    let dir = temp_dir("signed_clear");
    let data_dir = dir.join("node");
    let daemon = spawn_daemon("stage2_signed_clear_live_parity", &data_dir);
    let node = daemon.addr;

    let (alice_wf, alice_addr, _) = init_funded_wallet(&dir, "alice", 0xA1, node);
    let (bob_wf, bob_addr, bob_seed) = init_funded_wallet(&dir, "bob", 0xB2, node);
    let asset_id = issue_token(&bob_seed, 0x41, node);
    assert_eq!(token_balance(&bob_wf, &asset_id, node), 10_000);

    // --- RB1-CRIT-01: `ClearBatchAuction` (tag 107) with signed orders + unsigned rejection ---
    let auction_id = Hash32([0xE1; 32]);
    let bid_order = BatchAuctionOrder {
        order_id: Hash32([0xD1; 32]),
        owner: alice_addr,
        is_bid: true,
        limit_price_bits: 2_000_000,
        units: 25,
        fee_bits: MIN_BASE_FEE_BITS,
    };
    let ask_order = BatchAuctionOrder {
        order_id: Hash32([0xD2; 32]),
        owner: bob_addr,
        is_bid: false,
        limit_price_bits: 1_500_000,
        units: 25,
        fee_bits: MIN_BASE_FEE_BITS,
    };
    let unsigned_113 = xcr_node::exchange::encode_batch_auction_order(&bid_order).to_vec();
    let raw_unsigned_resp = xcr_p2p::rpc_call(
        node,
        &NodeRpcRequest::ClearBatchAuction {
            asset_id,
            auction_id: Hash32([0xE9; 32]),
            orders: vec![unsigned_113],
        },
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(
        matches!(
            raw_unsigned_resp,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "raw unsigned 113-byte ClearBatchAuction must be rejected, got {raw_unsigned_resp:?}"
    );

    let signed_bid =
        cli_sign_batch_auction_order(&alice_wf, asset_id, auction_id, &bid_order).unwrap();
    let signed_ask =
        cli_sign_batch_auction_order(&bob_wf, asset_id, auction_id, &ask_order).unwrap();
    let bob_xcr_before = xcr_balance(&bob_wf, node);
    let clear_resp =
        cli_clear_batch_auction(asset_id, auction_id, &[signed_bid, signed_ask], node).unwrap();
    assert!(
        matches!(
            clear_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "signed ClearBatchAuction rejected by hardened executor: {clear_resp:?}"
    );
    assert_eq!(token_balance(&alice_wf, &asset_id, node), 25);
    assert_eq!(token_balance(&bob_wf, &asset_id, node), 9_975);
    assert!(xcr_balance(&bob_wf, node) > bob_xcr_before);

    daemon.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stage2_commit_reveal_live_parity() {
    if run_as_child_daemon() {
        return;
    }
    let dir = temp_dir("commit_reveal");
    let data_dir = dir.join("node");
    let daemon = spawn_daemon("stage2_commit_reveal_live_parity", &data_dir);
    let node = daemon.addr;

    let (alice_wf, alice_addr, _) = init_funded_wallet(&dir, "alice", 0xA3, node);
    let (_bob_wf, _bob_addr, bob_seed) = init_funded_wallet(&dir, "bob", 0xB4, node);
    let asset_id = issue_token(&bob_seed, 0x42, node);

    // --- RB1-CRIT-03: `SubmitBatchAuctionCommit` (tag 105) + `RevealBatchAuctionOrder` (106) ---
    let commit_wave = wait_for_fresh_epoch(node);
    let alice_bal_before_commit = xcr_balance(&alice_wf, node);
    let bid_order = BatchAuctionOrder {
        order_id: Hash32([0xD3; 32]),
        owner: alice_addr,
        is_bid: true,
        limit_price_bits: 2_000,
        units: 25,
        fee_bits: MIN_BASE_FEE_BITS,
    };
    let commit_salt = [0x55u8; 32];
    let (built_commit, commit_resp) = cli_submit_batch_auction_commit(
        &alice_wf,
        asset_id,
        commit_wave,
        &bid_order,
        commit_salt,
        Amount::ZERO,
        node,
    )
    .unwrap();
    let bond_fee = match built_commit.request {
        NodeRpcRequest::SubmitBatchAuctionCommit { bond_fee, .. } => bond_fee,
        ref other => panic!("unexpected commit request variant: {other:?}"),
    };
    let locked_bond = match commit_resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            ..
        } => {
            assert_eq!(contract_id, built_commit.commit_id);
            assert!(!amount.is_zero());
            amount
        }
        other => panic!("batch-auction commit rejected by hardened executor: {other:?}"),
    };
    // Protocol `CR-02` (`orders.rs:514-530`): deducts non-refundable weight-scaled `protocol_fee`
    // from `bond_fee` and locks/refunds `bond_fee - protocol_fee`.
    let protocol_fee = bond_fee
        .checked_sub(locked_bond)
        .expect("bond_fee must strictly cover locked_bond + protocol_fee");
    assert!(
        !protocol_fee.is_zero(),
        "non-refundable weight-scaled protocol_fee must be > 0"
    );
    let alice_bal_after_commit = xcr_balance(&alice_wf, node);
    assert_eq!(
        alice_bal_after_commit,
        alice_bal_before_commit.checked_sub(bond_fee).unwrap()
    );

    let auction_id = Hash32([0xE2; 32]);
    let reveal_wave = match cli_get_status(node).unwrap() {
        NodeRpcResponse::Status { epoch, .. } => epoch.0,
        other => panic!("unexpected GetStatus: {other:?}"),
    };
    assert!(
        reveal_wave > commit_wave,
        "expected active epoch > {commit_wave} after commit seal, got {reveal_wave}"
    );
    let reveal_resp = cli_reveal_batch_auction_order(
        built_commit.commit_id,
        asset_id,
        auction_id,
        reveal_wave,
        built_commit.order_bytes.clone(),
        built_commit.salt,
        node,
    )
    .unwrap();
    match reveal_resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            ..
        } => {
            assert_eq!(contract_id, built_commit.commit_id);
            assert_eq!(amount, locked_bond);
        }
        other => panic!("batch-auction reveal rejected by hardened executor: {other:?}"),
    }
    assert_eq!(
        xcr_balance(&alice_wf, node),
        alice_bal_before_commit.checked_sub(protocol_fee).unwrap()
    );

    daemon.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
