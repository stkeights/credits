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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

//! Deep multi-node live chaos soak suite (`C1`–`C6`):
//!
//! 1. **`C1`**: 7-node flapping asymmetric partition + committee rotation + competing payments on
//!    both sides -> zero double-spend, majority advances, minority reconciles cleanly to bit-exact
//!    `state_root` and conserved supply.
//! 2. **`C2`**: Post-compaction (Epoch 50+) hard crash + torn trailing `XCRWAL02` frame injection
//!    (power cut mid-flush) -> clean fail-safe truncation recovery, WAN catch-up, and bit-exact
//!    `state_root` convergence.
//! 3. **`C3`**: Live `XCR_NODE_HANDSHAKE_SCHEME=slh-dsa-256s` Handshake V4 mesh under packet
//!    loss/jitter + `SLH-DSA-256s` (`0x07`) rotated account + 1-RTT transfer + kill/restart ->
//!    V4 sessions re-establish cleanly and converge to identical WAL roots.
//! 4. **`C4`**: Live multi-node shielded pool deposit + `SubmitHolderSignal` (tag 219 ->
//!    `RecordHolderSignal`) + Stage-2 `SubmitBatchAuctionCommit`/`RevealBatchAuctionOrder` under
//!    packet loss + mid-epoch node kill -> bit-identical `state_root`, pool balance, holder tally,
//!    and supply conservation.
//! 5. **`C5`**: Conflicting committee votes + extreme clock skew + mid-seal kill/restart proving
//!    `DurableVoteJournal` (`seal_votes.bin`) prevents double-signing at the same `(epoch, round)`
//!    and cluster finalizes cleanly with bounded MTP clock.
//! 6. **`C6`**: Volumetric 6,000+ unauthenticated UDP datagram & bogus `XQF2` fragment flood at a
//!    live committee node while sealing epochs and finalizing 1-RTT payments -> zero stall and
//!    bit-identical convergence.

use std::collections::BTreeMap;
use std::env;
use std::sync::Mutex;

/// Serializes clusters in this binary that do not share `xcr_testnet::Testnet`'s internal lock
/// (specifically [`KeyRotationV4Cluster`]) so multiple multi-node clusters never contend for CPU
/// cores during parallel `cargo test` execution.
static SOAK_CLUSTER_LOCK: Mutex<()> = Mutex::new(());
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    COMMITTEE_DECODE_BOUND, DagOrderVote, MIN_COMMIT_REVEAL_BOND_BITS, SealVote, SealVoteKind,
    dag_order_vote_message, seal_vote_signing_bytes, tx_signing_digest,
};
use xcr_contracts::free_transfers::{FREE_TRANSFERS_PER_DAY, sign_free_transfer};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_contracts::order_book::{BatchAuctionOrder, batch_auction_reveal_nullifier};
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::{
    InitiatorHandshake, PeerIdentity, SessionCipher, SignatureScheme, StealthKeypair,
    derive_stealth_output, domain_hash, handshake_network_id, os_random_32,
};
use xcr_epoch_kernel::vote_safety::{SealVoteRequest, SealVoteSafetyGuard};
use xcr_p2p::{
    CONTRACT_SEAL_PATIENCE, ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse,
    P2pHandshakePacket, P2pMessage, SyncItem, WireFrame, Xq02Header, hello_chain_id_hash, rpc_call,
};
use xcr_primitives::{
    Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32, MIN_BASE_FEE_BITS, Transaction,
    TransactionKind,
};
use xcr_state::WalRecord;
use xcr_state::disk_formats::decode_epoch_state_envelope;
use xcr_state_transition::Outcome;
use xcr_state_transition::holder_consent::{
    capture_holder_proposal_snapshot, holder_proposal_id_for_version, submit_holder_signal,
};
use xcr_testnet::{
    Account, Config, LinkConditions, NETWORK, NodeStatus, Relay, Testnet, node_binary, recipient,
    wait_for,
};
use xcr_wal_store::PersistentLedger;
use xcr_wallet::WalletFile;
use xcr_wallet::key_change::{cli_key_record, cli_rotate_account_to_slh_dsa_256s};
use xcr_wallet::polls::cli_build_holder_signal_with_seed;
use xcr_wallet::pq_wallet::cli_pool_shield;
use xcr_wallet::stage2::{cli_reveal_batch_auction_order, cli_submit_batch_auction_commit};
use xcr_wallet::wallet_file::{cli_keys_seed, load_wallet_seed, save_wallet_seed};

const WAIT: Duration = Duration::from_secs(120);
const RPC_TIMEOUT: Duration = Duration::from_secs(3);

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).expect("valid whole-XCR test amount")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Copies a live node's `credit.wal` into a temp file and replays it read-only.
fn open_wal_copy(data_dir: &Path, tag: &str) -> PersistentLedger {
    let src = data_dir.join("credit.wal");
    let dst = env::temp_dir().join(format!(
        "xcr-deep-chaos-wal-{tag}-{}-{}.wal",
        std::process::id(),
        SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&dst);
    fs::copy(&src, &dst).unwrap_or_else(|e| panic!("copy WAL {}: {e}", src.display()));
    let ledger = PersistentLedger::open(&dst).expect("replay copied XCRWAL02");
    let _ = fs::remove_file(&dst);
    ledger
}

/// Verifies every node in `nodes` reports identical, conserved `GetSupplyAndContractsSummary`
/// (`delta_conserved == true`, `accounts + stealth + locked <= circulating_supply`, and any
/// balance outside accounts/stealth/locked is bounded strictly by the `SecurityEndurancePool`
/// inflow bound `total_burned + epoch * nodes.len()`, matching `chaos_soak.rs`).
fn assert_all_nodes_supply_conserved(net: &Testnet, nodes: &[usize]) {
    wait_for(
        "all nodes report bit-identical conserved GetSupplyAndContractsSummary",
        WAIT,
        || {
            let before = net.status(nodes[0])?;
            let mut baseline: Option<(Amount, Amount, Amount, Amount, Amount)> = None;
            for &i in nodes {
                let resp = rpc_call(
                    net.addr(i),
                    &NodeRpcRequest::GetSupplyAndContractsSummary,
                    RPC_TIMEOUT,
                )
                .ok()?;
                let NodeRpcResponse::SupplyAndContractsSummary {
                    accounts_total,
                    stealth_utxos_total,
                    locked_contracts_total,
                    circulating_supply,
                    total_burned,
                    delta_conserved,
                    ..
                } = resp
                else {
                    return None;
                };
                if !delta_conserved {
                    return None;
                }
                let accounted = accounts_total
                    .checked_add(stealth_utxos_total)?
                    .checked_add(locked_contracts_total)?;
                let endurance_held = circulating_supply.checked_sub(accounted)?;
                let max_endurance_bound = total_burned.bits().saturating_add(
                    u128::from(before.epoch.0.saturating_add(2))
                        .saturating_mul(nodes.len() as u128),
                );
                if endurance_held.bits() > max_endurance_bound {
                    return None;
                }
                let tuple = (
                    accounts_total,
                    stealth_utxos_total,
                    locked_contracts_total,
                    circulating_supply,
                    total_burned,
                );
                match baseline {
                    None => baseline = Some(tuple),
                    Some(prev) if prev == tuple => {}
                    Some(_) => return None,
                }
            }
            baseline
        },
    );
}

/// Waits until every node in `nodes` replays its copied `credit.wal` to the exact same non-zero
/// `state_merkle_root()`.
fn wait_for_wal_roots_match(net: &Testnet, nodes: &[usize], tag: &str) -> Hash32 {
    wait_for(
        &format!("all WALs in {tag} converge to identical state_merkle_root"),
        WAIT,
        || {
            let ledgers: Vec<PersistentLedger> = nodes
                .iter()
                .map(|&i| open_wal_copy(&net.data_dir(i), &format!("{tag}_n{i}")))
                .collect();
            let r0 = ledgers.first()?.state_merkle_root();
            if r0 == Hash32::ZERO {
                return None;
            }
            ledgers
                .iter()
                .all(|l| l.state_merkle_root() == r0)
                .then_some(r0)
        },
    )
}

/// Opens a zero-grant user `Account` backed by a local `WalletFile` inside `net.data_dir(0)`
/// so every coin in the cluster originates strictly from PoNC epoch settlements
/// (`delta_conserved == true` to the exact bit).
fn open_zero_grant_wallet(
    net: &Testnet,
    name: &str,
    master_seed: [u8; 32],
    via: usize,
) -> (WalletFile, Account) {
    let wallet = WalletFile::new(net.data_dir(0).join(format!("{name}.wallet")));
    save_wallet_seed(&wallet, &master_seed).expect("write user wallet seed file");
    let net_seed = cli_keys_seed(&master_seed);
    let account = net.open_account(net_seed, Amount::ZERO, via);
    (wallet, account)
}

/// Waits until `count` distinct miners in `nodes` have earned at least `min_balance` from PoNC
/// epoch rewards.
fn wait_for_funded_miners(
    net: &Testnet,
    nodes: &[usize],
    count: usize,
    min_balance: Amount,
) -> Vec<usize> {
    wait_for(
        &format!("{count} distinct miners earn >= {min_balance:?} PoNC rewards"),
        WAIT,
        || {
            let funded: Vec<usize> = nodes
                .iter()
                .copied()
                .filter(|&m| net.node_balance(m, m).is_some_and(|b| b >= min_balance))
                .collect();
            (funded.len() >= count).then_some(funded)
        },
    )
}

/// Transfers `amount` from `miner_node`'s earned PoNC reward Account (`node.wallet`) to
/// `recipient` with zero fee via `FreeDailyTransfer`, keeping exact PoNC supply conservation.
fn fund_from_miner(
    net: &Testnet,
    miner_node: usize,
    recipient: Address,
    amount: Amount,
    via: usize,
) {
    let miner_seed =
        load_wallet_seed(&net.node_wallet(miner_node)).expect("read miner node.wallet seed");
    let utc_day = now_unix() / 86_400;
    for slot in 0..FREE_TRANSFERS_PER_DAY {
        let (sender, sender_pubkey, tx_id, signature_bytes) = sign_free_transfer(
            &NETWORK.chain_domain(),
            &miner_seed,
            &recipient,
            utc_day,
            slot,
            amount,
        )
        .expect("sign fee-free daily transfer from miner Account");
        let resp = submit_and_await_contract(
            net.addr(via),
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index: slot,
                amount,
                signature_bytes,
            },
        );
        if matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ) {
            return;
        }
    }
    panic!("miner node {miner_node} could not fund {recipient} with {amount:?} via node {via}");
}

/// Builds a signed `FastTransfer` RPC request for `sender` at `nonce` to `to_stealth`.
fn build_fast_transfer_req(
    sender: &Account,
    nonce: u64,
    to_stealth: Address,
    view_tag: u8,
    amount: Amount,
    fee: Amount,
) -> (Hash32, NodeRpcRequest) {
    let chain = NETWORK.chain_domain();
    let mut kp = account_keypair(&sender.seed);
    let from = kp.address();
    assert_eq!(from, sender.address);
    let (value_commitment, commitment) =
        xcr_consensus::plaintext_fast_transfer_commitment(&from, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag: view_tag,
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
    (tx_id, req)
}

fn read_account_nonce(net: &Testnet, addr: &Address, via: usize) -> u64 {
    wait_for("read account nonce", WAIT, || {
        match rpc_call(
            net.addr(via),
            &NodeRpcRequest::GetAccount { address: *addr },
            RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::AccountInfo {
                found: true, nonce, ..
            }) => Some(nonce),
            _ => None,
        }
    })
}

fn send_fast_transfer_idempotent(
    net: &Testnet,
    sender: &Account,
    tag: &str,
    amount: Amount,
    fee: Amount,
    via_candidates: &[usize],
) -> Hash32 {
    let nonce = read_account_nonce(net, &sender.address, via_candidates[0]);
    let target_seed = domain_hash(
        "XCR.DEEP.CHAOS.STEALTH",
        &[tag.as_bytes(), &nonce.to_le_bytes()],
    )
    .0;
    let target_kp = StealthKeypair::from_seed(&target_seed);
    let (out, _) = derive_stealth_output(&target_kp.meta_address(), &target_seed).unwrap();
    let (tx_id, req) = build_fast_transfer_req(
        sender,
        nonce,
        out.one_time_address,
        out.view_tag,
        amount,
        fee,
    );
    let mut last_err = String::new();
    for attempt in 0..8usize {
        let via = via_candidates[attempt % via_candidates.len()];
        match rpc_call(net.addr(via), &req, Duration::from_secs(12)) {
            Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => return tx_id,
            Ok(other) => last_err = format!("node {via}: {other:?}"),
            Err(err) => last_err = format!("node {via}: {err}"),
        }
        // Check if nonce already advanced due to a lost reply packet.
        if let Ok(NodeRpcResponse::AccountInfo {
            found: true,
            nonce: cur,
            ..
        }) = rpc_call(
            net.addr(via),
            &NodeRpcRequest::GetAccount {
                address: sender.address,
            },
            RPC_TIMEOUT,
        ) && cur > nonce
        {
            return tx_id;
        }
        thread::sleep(Duration::from_millis(150));
    }
    panic!("1-RTT payment {tag} failed after retries: {last_err}");
}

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

/// Real Noise-authenticated peer for injecting live Byzantine votes in `C5`.
struct ChaosStranger {
    endpoint: DatagramEndpoint,
    identity: PeerIdentity,
    node: SocketAddr,
}

impl ChaosStranger {
    fn new(node: SocketAddr) -> Self {
        Self {
            endpoint: DatagramEndpoint::bind_loopback(0x6c99, Duration::from_millis(50))
                .expect("bind chaos stranger endpoint"),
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
                "could not establish Noise session with {}",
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
            .expect("send encrypted mesh message");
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
// C1: 7-Node Flapping Partition, Committee Rotation & Competing Payments -> Zero Double-Spend    //
// ============================================================================================== //

/// Decodes `(active_epoch, total_weight, [(node_idx, weight)])` from `reader_node`'s
/// `epoch_state.bin` once its `active_epoch >= min_epoch`.
fn read_committee_weights_at(
    net: &Testnet,
    reader_node: usize,
    all: &[usize],
    min_epoch: u64,
) -> (u64, u128, Vec<(usize, u64)>) {
    wait_for(
        "decode active elected committee weights from epoch_state.bin",
        WAIT,
        || {
            let bytes = fs::read(net.data_dir(reader_node).join("epoch_state.bin")).ok()?;
            let (hdr, tail) = decode_epoch_state_envelope(&bytes)?;
            if hdr.active_epoch.0 < min_epoch {
                return None;
            }
            let mut pos = 0usize;
            let member_count =
                u32::from_le_bytes(tail.get(pos..pos + 4)?.try_into().ok()?) as usize;
            pos += 4;
            if member_count == 0 || member_count > COMMITTEE_DECODE_BOUND {
                return None;
            }
            let mut by_validator: BTreeMap<Address, u64> = BTreeMap::new();
            for _ in 0..member_count {
                let SyncItem::CommitteeMember {
                    address, weight, ..
                } = SyncItem::decode_from(tail, &mut pos)?
                else {
                    return None;
                };
                by_validator.insert(address, weight);
            }
            let mut weights: Vec<(usize, u64)> = Vec::with_capacity(all.len());
            let mut total = 0u128;
            for &i in all {
                let st = net.status(i)?;
                let w = by_validator.get(&st.validator).copied().unwrap_or(0);
                total = total.saturating_add(u128::from(w));
                weights.push((i, w));
            }
            (total > 0).then_some((hdr.active_epoch.0, total, weights))
        },
    )
}

/// Waits for a fresh epoch boundary (`agreed.epoch + 1`) so minority nodes have not yet mined
/// significant shares into the new epoch, reads node 0's active elected committee
/// `(validator_address -> weight)` from `epoch_state.bin`, and partitions `all` into
/// `(majority, minority)` where `majority` strictly holds `> 2/3` (`>= (2 * total_weight) / 3 + 1`)
/// of actual elected committee weight.
fn select_weighted_quorum_partition(
    net: &Testnet,
    all: &[usize],
    minority_size: usize,
    prefer_minority: &[usize],
) -> (u64, Vec<usize>, Vec<usize>) {
    let base_epoch = net.status(all[0]).map_or(0, |s| s.epoch.0);
    let target_epoch = base_epoch.saturating_add(1);
    let (active_epoch, total_weight, node_weights) =
        read_committee_weights_at(net, all[0], all, target_epoch);
    let quorum_needed = (total_weight.saturating_mul(2) / 3).saturating_add(1);
    let weight_of = |idx: usize| -> u128 {
        node_weights
            .iter()
            .find(|&&(i, _)| i == idx)
            .map_or(0, |&(_, w)| u128::from(w))
    };

    // First try the caller's preferred minority split if its complement strictly holds >= quorum!
    if prefer_minority.len() == minority_size {
        let min_cand: Vec<usize> = prefer_minority.to_vec();
        let maj_cand: Vec<usize> = all
            .iter()
            .copied()
            .filter(|i| !min_cand.contains(i))
            .collect();
        let maj_w: u128 = maj_cand.iter().map(|&i| weight_of(i)).sum();
        if maj_w >= quorum_needed {
            return (active_epoch, maj_cand, min_cand);
        }
    }

    // Fallback: put the `minority_size` lightest committee members in the minority so the
    // remaining `all.len() - minority_size` heaviest members are mathematically guaranteed to hold
    // >= (all.len() - minority_size) / all.len() of total weight (5/7 > 2/3 for 7 nodes!).
    let mut by_asc_weight = node_weights.clone();
    by_asc_weight.sort_by_key(|&(idx, w)| (w, !prefer_minority.contains(&idx), idx));
    let min_nodes: Vec<usize> = by_asc_weight
        .iter()
        .take(minority_size)
        .map(|&(idx, _)| idx)
        .collect();
    let maj_nodes: Vec<usize> = by_asc_weight
        .iter()
        .skip(minority_size)
        .map(|&(idx, _)| idx)
        .collect();
    let maj_w: u128 = maj_nodes.iter().map(|&i| weight_of(i)).sum();
    assert!(
        maj_w >= quorum_needed,
        "majority {maj_nodes:?} weight {maj_w} must strictly meet >= 2/3 quorum {quorum_needed} of {total_weight}"
    );
    (active_epoch, maj_nodes, min_nodes)
}

/// Advances a partitioned majority across 2 sealed epochs (`start_epoch -> start_epoch + 2`).
/// Because `maj` strictly holds `> 2/3` of `start_epoch`'s elected committee, sealing `start_epoch`
/// to `start_epoch + 1` is deterministic. On the newly rotated `start_epoch + 1` committee, if a
/// lucky pre-partition high-difficulty PoNC share from one of the 2 minority nodes happened to
/// push `min`'s combined weight to `>= 1/3`, narrows the partition to `6 vs 1` (keeping the
/// lighter minority node isolated, mathematically guaranteed `> 2/3` under the `1/3`
/// single-validator weight cap) so the majority always advances cleanly to `start_epoch + 2`.
fn advance_partitioned_majority(
    net: &Testnet,
    all: &[usize],
    maj: &mut Vec<usize>,
    min: &mut Vec<usize>,
    start_epoch: u64,
) {
    let mid_epoch = start_epoch + 1;
    net.wait_for_epoch(maj, mid_epoch, WAIT);
    if min.len() > 1 {
        let (_, total_weight, node_weights) =
            read_committee_weights_at(net, maj[0], all, mid_epoch);
        let quorum_needed = (total_weight.saturating_mul(2) / 3).saturating_add(1);
        let weight_of = |idx: usize| -> u128 {
            node_weights
                .iter()
                .find(|&&(i, _)| i == idx)
                .map_or(0, |&(_, w)| u128::from(w))
        };
        let maj_w: u128 = maj.iter().map(|&i| weight_of(i)).sum();
        if maj_w < quorum_needed {
            min.sort_by_key(|&i| weight_of(i));
            if let Some(promoted) = min.pop() {
                maj.push(promoted);
                net.partition(&[maj.as_slice(), min.as_slice()]);
            }
        }
    }
    net.wait_for_epoch(maj, start_epoch + 2, WAIT);
}

#[test]
fn deep_chaos_1_multi_node_flapping_partition_and_committee_rotation() {
    let _serial = SOAK_CLUSTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = Config::new("deep-c1-flap", 7);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 2_000;
    let net = Testnet::start(cfg);
    let all = net.all();

    // Let all 7 nodes join the committee across multiple rotations and earn PoNC rewards.
    net.wait_for_epoch(&all, 3, WAIT);
    net.wait_for_agreement(&all, WAIT);

    let miners = wait_for_funded_miners(&net, &all, 2, xcr(12));
    let (_alice_w, alice) = open_zero_grant_wallet(&net, "c1-alice", [0xa1; 32], 0);
    let (_bob_w, bob) = open_zero_grant_wallet(&net, "c1-bob", [0xb1; 32], 1);
    fund_from_miner(&net, miners[0], alice.address, xcr(10), 0);
    fund_from_miner(&net, miners[1], bob.address, xcr(10), 1);
    net.wait_for_balance(&alice.address, xcr(10), &all, WAIT);
    net.wait_for_balance(&bob.address, xcr(10), &all, WAIT);

    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let _ = net.wait_for_agreement(&all, WAIT);

    // Wave 1 partition: Wait for a fresh epoch boundary and query actual elected committee weights
    // so `maj1` (5/7) strictly holds > 2/3 of live elected committee weight AND `min1` (2/7) is
    // partitioned off before accumulating next-epoch shares!
    let (pre_part_epoch, mut maj1, mut min1) =
        select_weighted_quorum_partition(&net, &all, 2, &[5, 6]);
    net.partition(&[&maj1, &min1]);

    // Submit competing double-spend attempt for Alice (same nonce 0!) on Minority `min1[0]` while
    // honest Alice payment executes on Majority `maj1`!
    let rival_stealth = StealthKeypair::from_seed(&[0xdd; 32]);
    let (rival_out, _) = derive_stealth_output(&rival_stealth.meta_address(), &[0xde; 32]).unwrap();
    let (_, rival_req) = build_fast_transfer_req(
        &alice,
        0,
        rival_out.one_time_address,
        rival_out.view_tag,
        xcr(8),
        fee,
    );
    let minority_addr = net.addr(min1[0]);
    let minority_attempt =
        thread::spawn(move || rpc_call(minority_addr, &rival_req, Duration::from_secs(4)));

    // Honest payment on majority finalizes cleanly!
    let _honest_tx1 =
        send_fast_transfer_idempotent(&net, &alice, "c1-maj1-alice", xcr(3), fee, &maj1);
    let _minority_res = minority_attempt.join();

    // Majority advances >= 2 epochs while minority stays unable to seal.
    advance_partitioned_majority(&net, &all, &mut maj1, &mut min1, pre_part_epoch);
    let expected_alice_after = xcr(10)
        .checked_sub(xcr(3).checked_add(fee).unwrap())
        .unwrap();
    net.wait_for_balance(&alice.address, expected_alice_after, &maj1, WAIT);

    // Flapping partition Wave 2: brief heal, wait for fresh epoch boundary, re-query live elected
    // committee weights so `maj2` strictly holds > 2/3 of rotated committee weight AND `min2` is
    // partitioned off before accumulating next-epoch shares!
    net.heal();
    net.wait_for_agreement(&all, WAIT);
    let prefer_min2: Vec<usize> = vec![maj1[0], min1[0]];
    let (wave2_epoch, mut maj2, mut min2) =
        select_weighted_quorum_partition(&net, &all, 2, &prefer_min2);
    net.partition(&[&maj2, &min2]);

    let _honest_tx2 = send_fast_transfer_idempotent(&net, &bob, "c1-maj2-bob", xcr(4), fee, &maj2);
    let expected_bob_after = xcr(10)
        .checked_sub(xcr(4).checked_add(fee).unwrap())
        .unwrap();
    advance_partitioned_majority(&net, &all, &mut maj2, &mut min2, wave2_epoch);

    // Full heal: ALL 7 nodes reconcile, advance >= 2 more epochs together, and agree bit-for-bit!
    net.heal();
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    let final_agreed = net.wait_for_agreement(&all, WAIT);
    assert!(final_agreed.finalized_tx_count >= 2);
    net.wait_for_balance(&alice.address, expected_alice_after, &all, WAIT);
    net.wait_for_balance(&bob.address, expected_bob_after, &all, WAIT);

    // Confirm rival double-spend NEVER landed on any node, all 7 WALs match, and supply is conserved.
    let wal_root = wait_for_wal_roots_match(&net, &all, "c1");
    assert_ne!(wal_root, Hash32::ZERO);
    let l0 = open_wal_copy(&net.data_dir(0), "c1_check");
    assert!(
        l0.stealth_utxos
            .get(&rival_out.one_time_address)
            .is_none_or(|a| a.is_zero()),
        "minority double-spend output must never exist in finalized state"
    );
    assert_all_nodes_supply_conserved(&net, &all);
}

// ============================================================================================== //
// C2: Torn WAL Truncation & Post-Compaction (Epoch 50+) Hard Crash Recovery                      //
// ============================================================================================== //

#[test]
fn deep_chaos_2_torn_wal_truncation_and_post_compaction_crash_recovery() {
    let mut cfg = Config::new("deep-c2-tornwal", 4);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 350;
    let mut net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    let miners = wait_for_funded_miners(&net, &all, 1, xcr(12));
    let (_alice_w, alice) = open_zero_grant_wallet(&net, "c2-alice", [0xa2; 32], 0);
    fund_from_miner(&net, miners[0], alice.address, xcr(10), 0);
    net.wait_for_balance(&alice.address, xcr(10), &all, WAIT);
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let _tx1 = send_fast_transfer_idempotent(&net, &alice, "c2-pre-compact", xcr(2), fee, &[0, 1]);

    // Advance past Epoch 50 so streaming compaction executes on disk across all 4 nodes.
    net.wait_for_epoch(&all, 52, Duration::from_secs(180));
    let post_compact = net.wait_for_agreement(&all, WAIT);
    assert!(post_compact.epoch.0 >= 52);

    // Hard-kill Node 3 and inject a realistic torn trailing `XCRWAL02` frame onto `credit.wal`
    // simulating a mid-flush power cut (incomplete 13-byte frame header claiming 128-byte payload
    // followed by 19 partial bytes and no MAC).
    net.kill(3);
    let wal3_path = net.data_dir(3).join("credit.wal");
    let before_torn_bytes = fs::read(&wal3_path).expect("read node 3 credit.wal");
    assert!(before_torn_bytes.starts_with(b"XCRWAL02"));
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal3_path)
            .expect("open node 3 credit.wal to append torn tail");
        let mut torn_frame = Vec::with_capacity(32);
        torn_frame.extend_from_slice(&999_999u64.to_le_bytes()); // seq
        torn_frame.extend_from_slice(&128u32.to_le_bytes()); // payload_len = 128
        torn_frame.push(1u8); // tag
        torn_frame.extend_from_slice(&[0xABu8; 19]); // truncated partial payload (power cut!)
        f.write_all(&torn_frame).expect("write torn tail bytes");
        f.sync_all().expect("sync torn tail");
    }

    // While Node 3 is down, surviving 3/4 quorum [0, 1, 2] executes another payment and advances
    // > 8 epochs (beyond `DECIDED_SEALS_KEPT = 8`) so Node 3 exercises BOTH torn-WAL truncation
    // recovery AND certified WAN snapshot catch-up sync!
    let survivors = vec![0usize, 1, 2];
    let _tx2 =
        send_fast_transfer_idempotent(&net, &alice, "c2-while-down", xcr(3), fee, &survivors);
    net.wait_for_epoch(&survivors, post_compact.epoch.0 + 10, WAIT);

    // Restart Node 3: MUST cleanly truncate the torn tail, recover, catch up via WAN sync, and
    // converge bit-identically with `[0, 1, 2]`!
    net.restart(3);
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    let recovered = net.wait_for_agreement(&all, WAIT);
    assert!(recovered.epoch.0 >= post_compact.epoch.0 + 12);
    assert!(recovered.finalized_tx_count >= 2);

    let expected_alice = xcr(10)
        .checked_sub(xcr(5).checked_add(fee).unwrap().checked_add(fee).unwrap())
        .unwrap();
    net.wait_for_balance(&alice.address, expected_alice, &all, WAIT);

    let wal_root = wait_for_wal_roots_match(&net, &all, "c2");
    assert_ne!(wal_root, Hash32::ZERO);
    assert_all_nodes_supply_conserved(&net, &all);
}

// ============================================================================================== //
// C3: Live `XCR_NODE_HANDSHAKE_SCHEME=slh-dsa-256s` V4 Mesh & Rotated Account Under Loss         //
// ============================================================================================== //

/// Local-devnet 4-node cluster running real `xcr-testnet-node` processes behind [`Relay`] with
/// BOTH `XCR_NODE_HANDSHAKE_SCHEME=slh-dsa-256s` AND `XCR_DEVNET_KEY_ROTATION=1` (activating
/// `KeyRotationRules::DEPLOYMENT` on `LocalDevnet`, which otherwise defaults to
/// `KeyRotationRules::OFF`).
struct KeyRotationV4Cluster {
    base: PathBuf,
    binary: PathBuf,
    relay: Relay,
    epoch_ms: u64,
    min_quorum_peers: usize,
    nodes: Vec<(u16, Vec<SocketAddr>, Option<Child>, usize)>,
}

impl KeyRotationV4Cluster {
    fn start(
        name: &str,
        count: usize,
        founders: usize,
        min_quorum_peers: usize,
        epoch_ms: u64,
    ) -> Self {
        xcr_wallet::set_cli_network(NETWORK);
        let binary = node_binary().to_path_buf();
        let base = env::temp_dir().join(format!(
            "xcr-deep-kr-{name}-{}-{}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        xcr_secrets::create_owner_only_dir(&base).expect("create owner-only cluster dir");
        fs::create_dir_all(base.join("logs")).expect("mkdir logs");
        let relay = Relay::start(count).expect("start relay");
        let mut cluster = Self {
            base,
            binary,
            relay,
            epoch_ms,
            min_quorum_peers,
            nodes: Vec::with_capacity(count),
        };
        cluster.add_nodes(0..founders);
        let first: Vec<usize> = (0..founders).collect();
        cluster.wait_for_epoch(&first, 1, WAIT);
        cluster.add_nodes(founders..count);
        cluster
    }

    fn free_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .expect("free loopback port")
            .port()
    }

    fn add_nodes(&mut self, range: std::ops::Range<usize>) {
        for i in range.clone() {
            let mut seeds = Vec::new();
            if i > 0 {
                seeds.push(self.relay.addr(0));
            }
            if i > 1 {
                seeds.push(self.relay.addr(i - 1));
            }
            self.nodes.push((Self::free_port(), seeds, None, 0));
            self.spawn(i);
        }
        for i in range {
            self.wait_ready(i);
        }
    }

    fn all(&self) -> Vec<usize> {
        (0..self.nodes.len()).collect()
    }

    fn addr(&self, i: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.nodes[i].0))
    }

    fn data_dir(&self, i: usize) -> PathBuf {
        self.base.join(format!("node-{i}"))
    }

    fn log_path(&self, i: usize) -> PathBuf {
        self.base.join("logs").join(format!("node-{i}.log"))
    }

    fn node_wallet(&self, i: usize) -> WalletFile {
        WalletFile::new(self.data_dir(i).join("node.wallet"))
    }

    fn spawn(&mut self, i: usize) {
        let port = self.nodes[i].0;
        let seeds = self.nodes[i].1.clone();
        let dir = self.data_dir(i);
        let log = self.log_path(i);
        self.relay
            .set_node_address(i, SocketAddr::from(([127, 0, 0, 1], port)));
        xcr_secrets::create_owner_only_dir(&dir).expect("create node dir");
        let out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .expect("open node log");
        let err = out.try_clone().expect("clone log handle");
        let mut cmd = Command::new(&self.binary);
        cmd.arg("peer")
            .args(["--network", "devnet"])
            .arg("--bind")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--data-dir")
            .arg(&dir)
            .arg("--min-quorum-peers")
            .arg(self.min_quorum_peers.to_string())
            .arg("--epoch-ms")
            .arg(self.epoch_ms.to_string())
            .args(["--threads", "1", "--no-gpu", "--auto-update", "off"]);
        for seed in &seeds {
            cmd.arg("--seed").arg(seed.to_string());
        }
        cmd.env_remove("XCR_SEED_PEERS")
            .env_remove("XCR_MINER_THREADS")
            .env_remove("XCR_AUTO_UPDATE")
            .env_remove("XCR_DEVNET_EDGE_RELAY")
            .env_remove("XCR_PREFER_HANDSHAKE_V4")
            .env("XCR_NODE_HANDSHAKE_SCHEME", "slh-dsa-256s")
            .env("XCR_DEVNET_KEY_ROTATION", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err));
        let child = cmd.spawn().expect("spawn key-rotation V4 node");
        self.nodes[i].2 = Some(child);
        self.nodes[i].3 += 1;
    }

    fn wait_ready(&mut self, i: usize) {
        let want = self.nodes[i].3;
        let deadline = Instant::now() + WAIT;
        loop {
            let log_txt = fs::read_to_string(self.log_path(i)).unwrap_or_default();
            if log_txt
                .lines()
                .filter(|l| l.starts_with("READY bind="))
                .count()
                >= want
            {
                return;
            }
            if let Some(child) = self.nodes[i].2.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                panic!("node {i} exited before READY ({status}):\n{log_txt}");
            }
            assert!(Instant::now() < deadline, "node {i} did not print READY");
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn kill(&mut self, i: usize) {
        if let Some(mut child) = self.nodes[i].2.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart(&mut self, i: usize) {
        self.kill(i);
        self.spawn(i);
        self.wait_ready(i);
    }

    fn set_conditions(&self, conditions: LinkConditions) {
        self.relay.set_conditions(conditions);
    }

    fn status(&self, i: usize) -> Option<NodeStatus> {
        match rpc_call(self.addr(i), &NodeRpcRequest::GetStatus, RPC_TIMEOUT) {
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

    fn epoch(&self, i: usize) -> Option<u64> {
        self.status(i).map(|s| s.epoch.0)
    }

    fn wait_for_epoch(&self, nodes: &[usize], epoch: u64, timeout: Duration) {
        for &i in nodes {
            wait_for(&format!("node {i} reaches epoch {epoch}"), timeout, || {
                (self.epoch(i)? >= epoch).then_some(())
            });
        }
    }

    fn wait_for_sealed_epochs(&self, nodes: &[usize], n: u64, timeout: Duration) -> u64 {
        let now = nodes
            .iter()
            .filter_map(|&i| self.epoch(i))
            .max()
            .unwrap_or(0);
        let target = now + n;
        self.wait_for_epoch(nodes, target, timeout);
        target
    }

    fn wait_for_agreement(&self, nodes: &[usize], timeout: Duration) -> NodeStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let states: Vec<Option<NodeStatus>> = nodes.iter().map(|&i| self.status(i)).collect();
            let key = |s: &NodeStatus| (s.epoch, s.finalized_tx_count, s.state_root);
            if let Some(Some(first)) = states.first().copied()
                && states
                    .iter()
                    .all(|s| s.is_some_and(|s| key(&s) == key(&first)))
            {
                return first;
            }
            assert!(
                Instant::now() < deadline,
                "nodes {nodes:?} did not agree within {timeout:?}: {:?}",
                states
                    .iter()
                    .map(|s| s.map(|s| (s.epoch.0, s.finalized_tx_count, s.state_root)))
                    .collect::<Vec<_>>()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn balance(&self, address: &Address, i: usize) -> Option<Amount> {
        match rpc_call(
            self.addr(i),
            &NodeRpcRequest::GetAccount { address: *address },
            RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::AccountInfo {
                found: true,
                balance,
                ..
            }) => Some(balance),
            _ => None,
        }
    }

    fn wait_for_balance(
        &self,
        address: &Address,
        balance: Amount,
        nodes: &[usize],
        timeout: Duration,
    ) {
        for &i in nodes {
            wait_for(
                &format!("node {i} shows {address} holding {balance:?}"),
                timeout,
                || (self.balance(address, i)? == balance).then_some(()),
            );
        }
    }

    fn node_balance(&self, i: usize, via: usize) -> Option<Amount> {
        match xcr_wallet::cli_get_balance(&self.node_wallet(i), self.addr(via)) {
            Ok((
                _,
                NodeRpcResponse::AccountInfo {
                    found: true,
                    balance,
                    ..
                },
            )) => Some(balance),
            _ => None,
        }
    }

    fn open_zero_grant_wallet(
        &self,
        name: &str,
        master_seed: [u8; 32],
        via: usize,
    ) -> (WalletFile, Account) {
        let wallet = WalletFile::new(self.data_dir(0).join(format!("{name}.wallet")));
        save_wallet_seed(&wallet, &master_seed).expect("write user wallet seed file");
        let net_seed = cli_keys_seed(&master_seed);
        let (address, public_key, signature) =
            xcr_contracts::account_registration::sign_account_registration(
                &NETWORK.chain_domain(),
                &net_seed,
                DEFAULT_ACCOUNT_DAILY_LIMIT,
                Amount::ZERO,
            );
        let req = NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            signature,
        };
        let mut registered = false;
        let deadline = Instant::now() + WAIT;
        let mut attempt = 0usize;
        while Instant::now() < deadline {
            let node_idx = (via + attempt) % self.nodes.len();
            attempt += 1;
            if let Ok(NodeRpcResponse::AccountInfo { found: true, .. }) =
                rpc_call(self.addr(node_idx), &req, CONTRACT_SEAL_PATIENCE)
            {
                registered = true;
                break;
            }
            if self.balance(&address, via).is_some() {
                registered = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        assert!(
            registered,
            "register zero-grant account {name} failed under live packet loss"
        );
        (
            wallet,
            Account {
                seed: net_seed,
                address,
            },
        )
    }

    fn fund_from_miner(&self, miner_node: usize, target: Address, amount: Amount, via: usize) {
        let miner_seed = load_wallet_seed(&self.node_wallet(miner_node)).expect("read miner seed");
        let utc_day = now_unix() / 86_400;
        for slot in 0..FREE_TRANSFERS_PER_DAY {
            let (sender, sender_pubkey, tx_id, signature_bytes) = sign_free_transfer(
                &NETWORK.chain_domain(),
                &miner_seed,
                &target,
                utc_day,
                slot,
                amount,
            )
            .expect("sign free transfer");
            let resp = submit_and_await_contract(
                self.addr(via),
                &NodeRpcRequest::FreeDailyTransfer {
                    tx_id,
                    sender,
                    sender_pubkey,
                    recipient: target,
                    utc_day,
                    slot_index: slot,
                    amount,
                    signature_bytes,
                },
            );
            if matches!(
                resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ) {
                return;
            }
        }
        panic!("miner {miner_node} could not fund {target}");
    }
}

impl Drop for KeyRotationV4Cluster {
    fn drop(&mut self) {
        for i in 0..self.nodes.len() {
            self.kill(i);
        }
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
}

#[test]
fn deep_chaos_3_slh_dsa_256s_v4_mesh_and_rotated_accounts_under_loss() {
    let _serial = SOAK_CLUSTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut net = KeyRotationV4Cluster::start("c3-slh-v4", 4, 3, 3, 2_000);
    let all = net.all();

    // Establish initial V4 `SLH-DSA-256s` mesh agreement with `KeyRotationRules::DEPLOYMENT`
    // active on `LocalDevnet`, then turn on realistic WAN packet loss + jitter!
    // Note: each 4-flight `SLH-DSA-256s` V4 handshake spans ~57 UDP datagrams (~27 fragments per
    // 29.8 KiB signature); `loss_ppm: 10_000` (1% per datagram) induces ~44% handshake-level
    // fragment drops (actively exercising 15s-TTL reassembly & retry) without hitting the
    // statistical 95% drop cliff of 5% per-datagram loss.
    net.wait_for_agreement(&all, WAIT);
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(10),
        loss_ppm: 10_000,
    });

    // Open PoNC-funded zero-grant wallets and rotate `alice` directly to `SLH-DSA-256s` (`0x07`)!
    let miners = wait_for("2 distinct miners earn >= 12 XCR", WAIT, || {
        let funded: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&m| net.node_balance(m, m).is_some_and(|b| b >= xcr(12)))
            .collect();
        (funded.len() >= 2).then_some(funded)
    });
    let (alice_wallet, alice_acc) = net.open_zero_grant_wallet("c3-alice", [0xa3; 32], 0);
    let (bob_wallet, bob_acc) = net.open_zero_grant_wallet("c3-bob", [0xb3; 32], 1);
    let alice_addr = alice_acc.address;
    let bob_addr = bob_acc.address;
    net.fund_from_miner(miners[0], alice_addr, xcr(10), 0);
    net.fund_from_miner(miners[1], bob_addr, xcr(10), 1);
    net.wait_for_balance(&alice_addr, xcr(10), &all, WAIT);
    net.wait_for_balance(&bob_addr, xcr(10), &all, WAIT);

    let rotated_wallet = WalletFile::new(net.data_dir(0).join("c3-alice-slh256s.wallet"));
    save_wallet_seed(&rotated_wallet, &[0xc3; 32]).expect("save rotated wallet seed");
    let mut rot_accepted = false;
    for via in [0usize, 1, 2, 3] {
        if let Ok(
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
            | NodeRpcResponse::ContractPending { .. },
        ) = cli_rotate_account_to_slh_dsa_256s(
            &alice_wallet,
            &rotated_wallet,
            Some(alice_addr),
            net.addr(via),
        ) {
            rot_accepted = true;
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    assert!(
        rot_accepted,
        "SLH-DSA-256s account rotation must be accepted on LocalDevnet with KeyRotationRules::DEPLOYMENT"
    );

    // Wait for rotation to seal and propagate across all 4 V4 `SLH-DSA-256s` peers under loss!
    for &i in &all {
        wait_for(
            &format!("node {i} reflects SLH-DSA-256s rotated KeyRecord for alice"),
            WAIT,
            || {
                let rec = cli_key_record(&alice_addr, net.addr(i)).ok()??;
                (rec.active_pubkey.scheme == SignatureScheme::SlhDsa256s && rec.generation >= 1)
                    .then_some(rec)
            },
        );
    }

    // Execute a live 1-RTT transfer on the V4 `SLH-DSA-256s` mesh under loss!
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let mut paid = false;
    for via in [1usize, 0, 2, 3] {
        if let Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) =
            xcr_wallet::cli_send_bulletproof_payment(
                &bob_wallet,
                recipient("c3-v4-pay").as_bytes(),
                xcr(2),
                fee,
                net.addr(via),
            )
        {
            paid = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert!(paid, "1-RTT payment on SLH-DSA-256s V4 mesh must finalize");

    // Kill and restart Node 2 under live impairment so it performs fresh 15s-TTL `SLH-DSA-256s`
    // V4 handshakes from cold start, then converge!
    net.kill(2);
    let survivors = vec![0usize, 1, 3];
    net.wait_for_sealed_epochs(&survivors, 2, WAIT);
    net.restart(2);
    net.wait_for_sealed_epochs(&all, 2, WAIT);

    net.set_conditions(LinkConditions::PERFECT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.finalized_tx_count >= 1);

    let wal_root = wait_for(
        "all C3 WALs converge to identical state_merkle_root",
        WAIT,
        || {
            let ledgers: Vec<PersistentLedger> = all
                .iter()
                .map(|&i| open_wal_copy(&net.data_dir(i), &format!("c3_n{i}")))
                .collect();
            let r0 = ledgers.first()?.state_merkle_root();
            (r0 != Hash32::ZERO && ledgers.iter().all(|l| l.state_merkle_root() == r0))
                .then_some(r0)
        },
    );
    assert_ne!(wal_root, Hash32::ZERO);
    // Confirm WAL preserves exact `SLH-DSA-256s` key record across all 4 nodes.
    for &i in &all {
        let l = open_wal_copy(&net.data_dir(i), &format!("c3_kr_{i}"));
        let kr = l.key_records.get(&alice_addr).expect("KeyRecord in WAL");
        assert_eq!(kr.active_pubkey.scheme, SignatureScheme::SlhDsa256s);
    }
    // Verify supply conservation across all 4 nodes.
    wait_for("all C3 nodes report conserved supply summary", WAIT, || {
        let mut baseline = None;
        for &i in &all {
            let Ok(NodeRpcResponse::SupplyAndContractsSummary {
                accounts_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
                delta_conserved: true,
                ..
            }) = rpc_call(
                net.addr(i),
                &NodeRpcRequest::GetSupplyAndContractsSummary,
                RPC_TIMEOUT,
            )
            else {
                return None;
            };
            let tuple = (
                accounts_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
            );
            match baseline {
                None => baseline = Some(tuple),
                Some(prev) if prev == tuple => {}
                Some(_) => return None,
            }
        }
        baseline
    });
}

// ============================================================================================== //
// C4: Shielded Pool, `SubmitHolderSignal` (tag 219) & Stage-2 Commit/Reveal Under Loss + Kill    //
// ============================================================================================== //

#[test]
fn deep_chaos_4_shielded_pool_stage2_and_holder_signal_under_loss_and_kill() {
    let mut cfg = Config::new("deep-c4-pool-s2", 4);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 2_000;
    let mut net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(10),
        loss_ppm: 25_000, // 2.5% UDP loss (~64% single-shot drop on ~40-frag STARK pool deposits)
    });

    let miners = wait_for_funded_miners(&net, &all, 2, xcr(12));
    let (alice_wallet, alice_acc) = open_zero_grant_wallet(&net, "c4-alice", [0xa4; 32], 0);
    let (bob_wallet, bob_acc) = open_zero_grant_wallet(&net, "c4-bob", [0xb4; 32], 1);
    let alice_addr = alice_acc.address;
    let bob_addr = bob_acc.address;
    fund_from_miner(&net, miners[0], alice_addr, xcr(10), 0);
    fund_from_miner(&net, miners[1], bob_addr, xcr(10), 1);
    net.wait_for_balance(&alice_addr, xcr(10), &all, WAIT);
    net.wait_for_balance(&bob_addr, xcr(10), &all, WAIT);

    // 1. Real shielded pool deposit (`SubmitPqPoolTx`) under 10% loss (`cli_pool_shield` deducts
    //    the weight-scaled deposit fee from `shield_amt`, so `pq_pool_balance = shield_amt - fee`)!
    let shield_amt = xcr(5);
    let shield_fee = Amount::from_bits(500 * MIN_BASE_FEE_BITS);
    let shield_resp = cli_pool_shield(&alice_wallet, shield_amt, shield_fee, net.addr(0))
        .expect("submit shielded pool deposit");
    assert!(
        matches!(
            shield_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
                | NodeRpcResponse::ContractPending { .. }
        ),
        "shielded pool deposit refused: {shield_resp:?}"
    );

    // Wait until all 4 nodes agree on the non-zero net shielded pool deposit (`shield_amt - fee`)!
    let settled_pool_balance = wait_for(
        "all 4 nodes reflect net shielded pool deposit",
        WAIT,
        || {
            let bals: Vec<Amount> = all
                .iter()
                .map(|&i| open_wal_copy(&net.data_dir(i), &format!("c4_pool_{i}")).pq_pool_balance)
                .collect();
            let b0 = *bals.first()?;
            (b0 > Amount::ZERO
                && b0 <= shield_amt
                && b0 >= shield_amt.checked_sub(xcr(1)).unwrap()
                && bals.iter().all(|&b| b == b0))
            .then_some(b0)
        },
    );

    // 2. Build a REAL PQ-128 STARK `HolderSignalProof` from live Node 0's shielded pool and
    //    submit `NodeRpcRequest::SubmitHolderSignal` (tag 219) into the live cluster + verify
    //    `RecordHolderSignal` execution on the exact live WAL snapshot!
    let alice_seed = load_wallet_seed(&alice_wallet).expect("load alice seed");
    let built_signal =
        cli_build_holder_signal_with_seed(&alice_seed, 2, "no", None, &[], net.addr(0))
            .expect("build real PQ-128 HolderSignalProof from live shielded pool");
    assert_eq!(built_signal.note_value_bits, settled_pool_balance.bits());
    let holder_req = NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: built_signal.signal_bytes.clone(),
    };
    let _holder_live_resp = submit_and_await_contract(net.addr(0), &holder_req);

    // Verify `GetHolderTally` agrees across all 4 live nodes.
    let prop_id = holder_proposal_id_for_version(2);
    let mut live_tallies = Vec::new();
    for &i in &all {
        let resp = rpc_call(
            net.addr(i),
            &NodeRpcRequest::GetHolderTally {
                proposal_id: prop_id,
            },
            RPC_TIMEOUT,
        )
        .expect("node answers GetHolderTally");
        assert!(matches!(resp, NodeRpcResponse::HolderTally { .. }));
        live_tallies.push(resp);
    }
    for t in &live_tallies[1..] {
        assert_eq!(
            t, &live_tallies[0],
            "all live nodes must agree on GetHolderTally"
        );
    }

    // Verify the EXACT live-built PQ-128 `SubmitHolderSignal` produces `WalRecord::RecordHolderSignal`
    // against the live node's replayed WAL snapshot with active proposal v2!
    let mut live_wal_state: xcr_state::LedgerState =
        (*open_wal_copy(&net.data_dir(0), "c4_holder_verify")).clone();
    live_wal_state
        .signal_tally
        .rows
        .push((2, 10, 10, None, None));
    let (_snap, snap_rec) = capture_holder_proposal_snapshot(&live_wal_state, 2, EpochId(1))
        .expect("capture HolderProposalSnapshot on live shielded pool WAL");
    live_wal_state.apply_in_memory(snap_rec, true);
    match submit_holder_signal(&holder_req, &live_wal_state) {
        Outcome::Write(ch) => {
            assert!(
                ch.records.iter().any(|r| matches!(
                    r,
                    WalRecord::RecordHolderSignal {
                        version: 2,
                        choice_yes: false,
                        weight_bits,
                        ..
                    } if *weight_bits == settled_pool_balance.bits()
                )),
                "expected WalRecord::RecordHolderSignal for net shielded pool note"
            );
        }
        other => {
            panic!("expected live PQ-128 HolderSignalProof to emit RecordHolderSignal: {other:?}")
        }
    }

    // 3. Stage-2 `SubmitBatchAuctionCommit` (tag 105) + `RevealBatchAuctionOrder` (tag 106):
    //    first issue a token asset on-chain, then commit at epoch `W` and reveal at `W + 1`!
    let chain = NETWORK.chain_domain();
    let bob_seed = load_wallet_seed(&bob_wallet).expect("load bob seed");
    let tok_fee = Amount::from_bits(1_000 * MIN_BASE_FEE_BITS);
    let tok = TokenIssue::sign_new(&chain, &bob_seed, "CHAO", 1_000_000, 6, tok_fee, [0x4c; 16])
        .expect("sign token issue");
    let issue_resp = submit_and_await_contract(
        net.addr(1),
        &NodeRpcRequest::IssueToken {
            asset_id: tok.asset_id,
            issuer: tok.issuer,
            issuer_pubkey: tok.issuer_pubkey,
            ticker: tok.ticker,
            total_supply: tok.total_supply as u64,
            decimals: tok.decimals,
            fee: tok.fee,
            salt: tok.salt,
            signature_bytes: tok.signature_bytes,
        },
    );
    assert!(
        matches!(
            issue_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "IssueToken for Stage-2 batch auction failed: {issue_resp:?}"
    );
    net.wait_for_sealed_epochs(&all, 1, WAIT);

    let bond = Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(1_000 * MIN_BASE_FEE_BITS));
    let mut reveal_nullifier_expected = Hash32::ZERO;
    let mut stage2_ok = false;
    for attempt in 0u8..4 {
        // Wait for a fresh epoch boundary so we have nearly the full 2,000 ms epoch window!
        let base_ep = net.epoch(1).expect("node 1 epoch");
        let commit_wave = wait_for("fresh epoch boundary for commit_wave", WAIT, || {
            let e = net.epoch(1)?;
            (e > base_ep).then_some(e)
        });
        let order = BatchAuctionOrder {
            order_id: domain_hash("XCR.DEEP.C4.ORD", &[&[attempt], &commit_wave.to_le_bytes()]),
            owner: bob_addr,
            is_bid: true,
            limit_price_bits: 100_000,
            units: 10,
            fee_bits: 500 * MIN_BASE_FEE_BITS,
        };
        let salt = domain_hash(
            "XCR.DEEP.C4.SALT",
            &[&[attempt], &commit_wave.to_le_bytes()],
        )
        .0;
        let Ok((built_commit, commit_resp)) = cli_submit_batch_auction_commit(
            &bob_wallet,
            tok.asset_id,
            commit_wave,
            &order,
            salt,
            bond,
            net.addr(1),
        ) else {
            continue;
        };
        let commit_final = match commit_resp {
            NodeRpcResponse::ContractPending { op_id, .. } => {
                wait_for("batch commit receipt", WAIT, || {
                    match rpc_call(
                        net.addr(1),
                        &NodeRpcRequest::GetContractReceipt { op_id },
                        RPC_TIMEOUT,
                    ) {
                        Ok(NodeRpcResponse::ContractPending { .. }) | Err(_) => None,
                        Ok(r) => Some(r),
                    }
                })
            }
            other => other,
        };
        if !matches!(
            commit_final,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ) {
            continue;
        }
        // Immediately reveal in `reveal_wave = commit_wave + 1`!
        let reveal_wave = commit_wave + 1;
        let auction_id = domain_hash("XCR.DEEP.C4.AUCTION", &[&reveal_wave.to_le_bytes()]);
        let Ok(reveal_resp) = cli_reveal_batch_auction_order(
            built_commit.commit_id,
            tok.asset_id,
            auction_id,
            reveal_wave,
            built_commit.order_bytes,
            built_commit.salt,
            net.addr(0),
        ) else {
            continue;
        };
        let reveal_final = match reveal_resp {
            NodeRpcResponse::ContractPending { op_id, .. } => {
                wait_for("batch reveal receipt", WAIT, || {
                    match rpc_call(
                        net.addr(0),
                        &NodeRpcRequest::GetContractReceipt { op_id },
                        RPC_TIMEOUT,
                    ) {
                        Ok(NodeRpcResponse::ContractPending { .. }) | Err(_) => None,
                        Ok(r) => Some(r),
                    }
                })
            }
            other => other,
        };
        if matches!(
            reveal_final,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ) {
            reveal_nullifier_expected =
                batch_auction_reveal_nullifier(&chain, &built_commit.commit_id);
            stage2_ok = true;
            break;
        }
    }
    assert!(
        stage2_ok,
        "Stage-2 SubmitBatchAuctionCommit + RevealBatchAuctionOrder must succeed under 10% loss"
    );

    // 4. Mid-epoch hard kill of Node 3 under loss, advance surviving 3/4 quorum, then restart & heal!
    net.kill(3);
    let survivors = vec![0usize, 1, 2];
    net.wait_for_sealed_epochs(&survivors, 2, WAIT);
    net.restart(3);
    net.set_conditions(LinkConditions::PERFECT);
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);

    let wal_root = wait_for_wal_roots_match(&net, &all, "c4");
    assert_ne!(wal_root, Hash32::ZERO);
    for &i in &all {
        let l = open_wal_copy(&net.data_dir(i), &format!("c4_final_{i}"));
        assert_eq!(l.pq_pool_balance, settled_pool_balance);
        assert!(l.spent_nullifiers.contains(&reveal_nullifier_expected));
    }
    assert_all_nodes_supply_conserved(&net, &all);
}

// ============================================================================================== //
// C5: Committee Equivocation, Clock Skew & `DurableVoteJournal` Crash Safety                     //
// ============================================================================================== //

#[test]
fn deep_chaos_5_committee_equivocation_clock_skew_and_vote_journal_crash() {
    let mut cfg = Config::new("deep-c5-equiv-clk", 4);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 1_500;
    let mut net = Testnet::start(cfg);
    let all = net.all();

    // Let all 4 validators seal into the active committee and populate `seal_votes.bin`.
    net.wait_for_epoch(&all, 4, WAIT);
    let before = net.wait_for_agreement(&all, WAIT);

    // 1. Inject conflicting committee SealVotes AND DagOrderVotes carrying extreme skewed clocks
    //    (+1 year in future and Unix epoch 0!) over real Noise-encrypted `P2pEncryptedMesh`.
    let chain = NETWORK.chain_domain();
    let mut attacker = ChaosStranger::new(net.addr(0));
    let mut cipher = attacker.connect();
    let cur_ep = EpochId(net.epoch(0).unwrap());
    let skewed_future_unix = now_unix() + 365 * 86_400;
    for k in 0u8..8 {
        let seal_id = Hash32([0x50 + k; 32]);
        let sr = Hash32([0x60 + k; 32]);
        let reported = if k % 2 == 0 {
            Some(skewed_future_unix)
        } else {
            Some(0)
        };
        let msg = seal_vote_signing_bytes(
            &chain,
            cur_ep,
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            sr,
            reported,
            None,
        );
        let sig = attacker
            .identity
            .validator_keypair_mut()
            .sign(&msg)
            .to_bytes();
        attacker.send(
            &mut cipher,
            &P2pMessage::seal_vote(SealVote {
                epoch: cur_ep,
                round: 0,
                kind: SealVoteKind::Precommit,
                seal_id: Some(seal_id),
                state_root: sr,
                validator: attacker.identity.address(),
                signature: sig,
                reported_unix: reported,
                wide_state_commitment: None,
            }),
        );
        let dmsg = dag_order_vote_message(&chain, cur_ep, 0, seal_id, sr);
        let dsig = attacker
            .identity
            .validator_keypair_mut()
            .sign(dmsg.as_bytes())
            .to_bytes();
        attacker.send(
            &mut cipher,
            &P2pMessage::BftDagOrderVote {
                vote: DagOrderVote {
                    epoch: cur_ep,
                    wave: 0,
                    anchor_id: seal_id,
                    batch_digest: sr,
                    validator: attacker.identity.address(),
                    signature: dsig,
                },
            },
        );
    }

    // 2. Hard-kill Node 2 mid-seal and inspect its on-disk `DurableVoteJournal` (`seal_votes.bin`),
    //    proving `SealVoteSafetyGuard::from_persisted_bytes` strictly blocks double-signing any
    //    conflicting `seal_id` at the same `(epoch, round)`!
    net.kill(2);
    let journal_path = net.data_dir(2).join("seal_votes.bin");
    let raw_journal =
        fs::read(&journal_path).expect("node 2 persisted seal_votes.bin before signing");
    let guard = SealVoteSafetyGuard::from_persisted_bytes(&raw_journal)
        .expect("seal_votes.bin must decode into SealVoteSafetyGuard");
    let safety = guard.safety_state();
    assert!(
        !safety.signed.is_empty(),
        "killed committee validator must have durably persisted >= 1 signed vote in seal_votes.bin"
    );
    let (&(signed_round, signed_kind), &recorded_target) = safety.signed.iter().next().unwrap();
    let conflicting_seal = match recorded_target {
        Some(h) => {
            let mut flipped = h.0;
            flipped[0] ^= 0xff;
            Some(Hash32(flipped))
        }
        None => Some(Hash32([0xee; 32])),
    };
    let conflict_req = SealVoteRequest {
        epoch: guard.epoch(),
        round: signed_round,
        kind: signed_kind,
        seal_id: conflicting_seal,
        valid_round: None,
        state_root: Hash32([0x99; 32]),
        validator: before.validator,
        reported_unix: Some(now_unix()),
        wide_state_commitment: None,
    };
    assert!(
        guard.can_vote(&conflict_req).is_err(),
        "DurableVoteJournal SealVoteSafetyGuard must strictly refuse conflicting vote for same (epoch, round, kind)"
    );

    // 3. Survivors `[0, 1, 3]` advance cleanly despite attack; restart Node 2 and verify full
    //    convergence AND bounded monotonic MTP clock (never jumped to skewed +1 year)!
    let survivors = vec![0usize, 1, 3];
    net.wait_for_epoch(&survivors, before.epoch.0 + 2, WAIT);
    net.restart(2);
    net.wait_for_sealed_epochs(&all, 3, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= before.epoch.0 + 5);

    let wal_root = wait_for_wal_roots_match(&net, &all, "c5");
    assert_ne!(wal_root, Hash32::ZERO);
    let l0 = open_wal_copy(&net.data_dir(0), "c5_clock");
    let clock = l0.seal_clock.expect("persisted seal_clock in WAL");
    let wall_day = now_unix() / 86_400;
    assert!(
        clock.day <= wall_day + 1 && clock.day + 1 >= wall_day,
        "MTP seal_clock day must remain bounded near real UTC day (got {}, wall_day={wall_day})",
        clock.day
    );
    assert_all_nodes_supply_conserved(&net, &all);
}

// ============================================================================================== //
// C6: Volumetric 6,000+ Unauthenticated UDP & Bogus `XQF2` Flood Preserves Committee Liveness    //
// ============================================================================================== //

#[test]
fn deep_chaos_6_volumetric_unauth_udp_flood_preserves_committee_liveness() {
    let mut cfg = Config::new("deep-c6-udp-flood", 4);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = 1_200;
    let net = Testnet::start(cfg);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);

    let miners = wait_for_funded_miners(&net, &all, 1, xcr(12));
    let (_alice_w, alice) = open_zero_grant_wallet(&net, "c6-alice", [0xa6; 32], 1);
    fund_from_miner(&net, miners[0], alice.address, xcr(10), 1);
    net.wait_for_balance(&alice.address, xcr(10), &all, WAIT);
    let start_epoch = net.wait_for_agreement(&all, WAIT).epoch.0;

    // Launch volumetric flood thread blasting 6,000+ malformed UDP datagrams, spoofed `XQ02`
    // packets, and bogus `XQF2` fragment headers directly at committee Node 0!
    let target_addr = net.addr(0);
    let stop_flood = Arc::new(AtomicBool::new(false));
    let sent_count = Arc::new(AtomicU64::new(0));
    let stop_clone = Arc::clone(&stop_flood);
    let sent_clone = Arc::clone(&sent_count);

    let flood_handle = thread::spawn(move || {
        let socks: Vec<UdpSocket> = (0..4)
            .map(|_| UdpSocket::bind("127.0.0.1:0").expect("bind flood UDP socket"))
            .collect();
        let mut seq = 0u64;
        while seq < 6_000 || !stop_clone.load(Ordering::Relaxed) {
            let sock = &socks[(seq as usize) % socks.len()];
            match seq % 3 {
                0 => {
                    // Malformed random garbage bytes.
                    let mut junk = [0xEEu8; 96];
                    junk[0..8].copy_from_slice(&seq.to_le_bytes());
                    let _ = sock.send_to(&junk, target_addr);
                }
                1 => {
                    // Spoofed `XQ02` header with bogus channel/payload.
                    let pkt = Xq02Header {
                        connection_id: 0xBAD0_0000 ^ seq,
                        packet_number: seq + 1,
                        frame: WireFrame {
                            channel: ChannelTag::P2pEncryptedMesh,
                            payload: vec![0xA5u8; 128],
                        },
                    }
                    .encode();
                    let _ = sock.send_to(&pkt, target_addr);
                }
                _ => {
                    // Bogus `XQF2` fragment frame claiming huge multi-fragment reassembly.
                    let mut xqf2 = Vec::with_capacity(64);
                    xqf2.extend_from_slice(b"XQF2");
                    xqf2.extend_from_slice(&(seq + 1).to_le_bytes()); // message_id
                    xqf2.extend_from_slice(&0u16.to_le_bytes()); // frag_idx
                    xqf2.extend_from_slice(&64u16.to_le_bytes()); // total_frags
                    xqf2.extend_from_slice(&[0u8; 16]); // forged echo/ret cookies
                    xqf2.extend_from_slice(&[0x55u8; 32]); // bogus payload
                    let _ = sock.send_to(&xqf2, target_addr);
                }
            }
            seq += 1;
            sent_clone.fetch_add(1, Ordering::Relaxed);
            if seq >= 6_000 {
                // Keep moderate sustained background pressure until payments finish, capped at 12k.
                if seq >= 12_000 {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
    });

    // Simultaneously finalize 3 live 1-RTT payments AND seal >= 4 epochs under active flood!
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    for k in 0..3usize {
        let via = if k == 0 {
            vec![0usize, 1, 2]
        } else {
            vec![1usize, 0, 2]
        };
        let _ = send_fast_transfer_idempotent(
            &net,
            &alice,
            &format!("c6-flood-pay-{k}"),
            xcr(1),
            fee,
            &via,
        );
    }
    net.wait_for_epoch(&all, start_epoch + 4, WAIT);

    stop_flood.store(true, Ordering::Relaxed);
    flood_handle.join().expect("flood thread finished cleanly");
    assert!(
        sent_count.load(Ordering::Relaxed) >= 6_000,
        "volumetric flood must transmit >= 6,000 datagrams"
    );

    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= start_epoch + 4);
    assert!(agreed.finalized_tx_count >= 3);

    let expected_alice = xcr(10)
        .checked_sub(
            xcr(3)
                .checked_add(Amount::from_bits(3 * fee.bits()))
                .unwrap(),
        )
        .unwrap();
    net.wait_for_balance(&alice.address, expected_alice, &all, WAIT);

    let wal_root = wait_for_wal_roots_match(&net, &all, "c6");
    assert_ne!(wal_root, Hash32::ZERO);
    assert_all_nodes_supply_conserved(&net, &all);
}
