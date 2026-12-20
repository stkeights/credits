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

//! Multi-process adversarial launch and recovery chaos soak (`IFR-16`).
//!
//! Drives a real UDP [`Testnet`] of 5 to 12 OS node processes through:
//! 1. Local-devnet Bitcoin-header standby: three nodes stay at Epoch 0 with zero supply until
//!    the compiled-in rehearsal header chain is installed, then they unlock and seal together.
//!    Mainnet still unlocks only from its pinned checkpoint.
//! 2. Genesis Epoch-0 unlock (`founders = 3`) and latecomer catch-up (`3..nodes`), opening two
//!    user `Account`s (`alice`, `bob`) across distinct nodes funded purely from earned PoNC miner
//!    rewards (zero synthetic supply injection). The devnet checkpoint interval is 8 epochs;
//!    once the handover to checkpoint 8 is certified, interior seals `1..7` are pruned.
//! 3. `25%` UDP packet loss (`250,000 ppm`) with latency/jitter, asymmetric network partitioning,
//!    live 1-RTT Bulletproof payments on the majority partition, epoch sealing under packet loss,
//!    and partition healing without quorum deadlock.
//! 4. Hard `SIGKILL` (`Testnet::kill`) mid-epoch write-ahead log (`XCRWAL01`) crashes on two
//!    nodes, live payments and epoch advancement through surviving nodes, and on-disk WAL replay
//!    recovery (`Testnet::restart`) back to the exact cluster `state_root`.
//! 5. Staged self-update: `--self-check` and `--shadow-replay` on a healthy WAL and on damaged
//!    copies, then a scratch-binary swap that restores the previous bytes after two failed boots.
//! 6. Bit-exact quorum convergence (`wait_for_agreement`) and `GetSupplyAndContractsSummary`
//!    conservation audit across every node (`accounts_total + stealth_utxos_total +
//!    locked_contracts_total == circulating_supply`).

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_contracts::free_transfers::{FREE_TRANSFERS_PER_DAY, sign_free_transfer};
use xcr_contracts::keys::{account_keypair, sign_self_contained};
use xcr_crypto::{StealthMetaAddress, derive_stealth_output_with_memo_key, domain_hash};
use xcr_p2p::{CONTRACT_SEAL_PATIENCE, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{
    Address, Amount, BITS_PER_CREDIT, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind,
};
use xcr_wallet::WalletFile;
use xcr_wallet::wallet_file::{cli_keys_seed, load_wallet_seed, save_wallet_seed};

use crate::{Config, LinkConditions, NETWORK, Testnet, node_binary, recipient, wait_for};

const WAL_MAGIC: &[u8; 8] = b"XCRWAL02";
const WAL_FRAME_HEADER_BYTES: usize = 13;
const WAL_FRAME_CHECKSUM_BYTES: usize = 16;

static SOAK_RUNS: AtomicU32 = AtomicU32::new(0);

/// Parameters for [`run_chaos_launch_soak`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChaosSoakConfig {
    /// Total node processes in the test network (`5..=12`, default `5`).
    pub nodes: usize,
    /// Target epoch duration in milliseconds (default `1_500`).
    pub epoch_ms: u64,
    /// Simulated UDP packet drop rate in parts per million (default `250_000` = `25%` drop).
    pub packet_loss_ppm: u32,
    /// Simulated one-way link latency in milliseconds (default `15`).
    pub latency_ms: u64,
    /// Simulated per-packet jitter window in milliseconds (default `15`).
    pub jitter_ms: u64,
    /// Adversarial chaos rounds to execute against the cluster (default `1`; e.g. `120` for
    /// multi-hour soak rehearsals).
    pub rounds: usize,
}

impl Default for ChaosSoakConfig {
    fn default() -> Self {
        Self {
            nodes: 5,
            epoch_ms: 1_500,
            packet_loss_ppm: 250_000,
            latency_ms: 15,
            jitter_ms: 15,
            rounds: 1,
        }
    }
}

/// Verified outcome of [`run_chaos_launch_soak`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChaosSoakReport {
    /// Settled epoch agreed across all nodes at completion.
    pub final_epoch: u64,
    /// Total finalized 1-RTT payments agreed across all nodes.
    pub finalized_tx_count: u64,
    /// Final authenticated ledger `state_root` shared by every node.
    pub final_state_root: Hash32,
    /// Final circulating `XCR` supply agreed across all nodes.
    pub circulating_supply: Amount,
    /// Cumulative permanently burned `XCR` fees agreed across all nodes.
    pub total_burned: Amount,
    /// Total UDP datagrams dropped by the impairment relay (random loss + partition cuts).
    pub dropped_packets: u64,
    /// Number of hard `SIGKILL` mid-epoch WAL crash-and-restart recoveries verified.
    pub wal_crash_restarts: usize,
    /// `true` once `--self-check`, healthy `--shadow-replay`, and corrupted-WAL rejection pass.
    pub canary_shadow_replay_verified: bool,
    /// `true` once standby nodes unlock from the rehearsal Bitcoin header chain and seal.
    pub genesis_standby_unlocked: bool,
    /// `true` once checkpoint 8's handover has dropped interior seals `1..7` on every node.
    pub seal_chain_pruned: bool,
    /// `true` once a staged executable is restored from `<exe>.prev` after two failed boots.
    pub binary_canary_rolled_back: bool,
    /// `true` once every node reports `delta_conserved` and exact bit-for-bit supply equality.
    pub supply_delta_conserved: bool,
}

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let path = env::temp_dir().join(format!(
            "xcr-chaos-soak-{}-{}-{tag}",
            std::process::id(),
            SOAK_RUNS.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        xcr_secrets::create_owner_only_dir(&path)
            .expect("create owner-only chaos soak scratch directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!(
                "Chaos soak scratch files kept for inspection in {}",
                self.path.display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).expect("valid whole-XCR test amount")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn phase_timeout_for(epoch_ms: u64) -> Duration {
    Duration::from_millis(epoch_ms.saturating_mul(60).max(90_000))
}

/// Opens a zero-grant user `Account` on `via` backed by a local `WalletFile` in `scratch`, so
/// every coin in the cluster originates strictly from PoNC epoch settlements.
fn open_zero_grant_user_wallet(
    net: &Testnet,
    scratch: &ScratchDir,
    name: &str,
    master_seed: [u8; 32],
    via: usize,
) -> (WalletFile, Address) {
    let wallet = WalletFile::new(scratch.path().join(format!("{name}.wallet")));
    save_wallet_seed(&wallet, &master_seed).expect("write user wallet seed file");
    let net_seed = cli_keys_seed(&master_seed);
    let account = net.open_account(net_seed, Amount::ZERO, via);
    (wallet, account.address)
}

/// Transfers `amount` from `miner_node`'s earned PoNC reward `Account` (`node.wallet`) to
/// `recipient` with zero fee via `FreeDailyTransfer`, leaving at least `1 XCR` in the miner's
/// `Account`.
fn fund_user_from_miner_rewards(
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
        let resp = rpc_call(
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
            CONTRACT_SEAL_PATIENCE,
        )
        .expect("node answers fee-free daily transfer");
        if matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ) {
            return;
        }
    }
    panic!(
        "miner node {miner_node} could not fund {recipient} with {amount:?} via node {via} across free daily slots"
    );
}

/// Picks two distinct miners whose earned PoNC reward balances exceed `min_balance`.
fn wait_for_two_funded_miners(
    net: &Testnet,
    nodes: &[usize],
    min_balance: Amount,
    timeout: Duration,
) -> (usize, usize) {
    wait_for(
        "two distinct miners earn enough PoNC rewards to fund user Accounts",
        timeout,
        || {
            let funded: Vec<usize> = nodes
                .iter()
                .copied()
                .filter(|&m| net.node_balance(m, m).is_some_and(|b| b >= min_balance))
                .collect();
            (funded.len() >= 2).then(|| (funded[0], funded[1]))
        },
    )
}

/// Submits a 1-RTT payment with idempotent retry under heavy UDP packet loss (`25%` drop).
///
/// Signs ONE canonical `FastTransfer` at the sender's current nonce and re-submits that exact
/// `tx_id` across `via_candidates`, so partial committee votes from an earlier dropped attempt
/// never trigger a double-spend equivocation lock conflict on retry.
#[allow(clippy::too_many_arguments)]
fn submit_1rtt_payment(
    net: &Testnet,
    wallet: &WalletFile,
    sender_addr: &Address,
    expected_before: Amount,
    recipient_tag: &str,
    amount: Amount,
    fee: Amount,
    via_candidates: &[usize],
) -> Amount {
    assert!(
        !via_candidates.is_empty(),
        "need at least one candidate node"
    );
    let debit = amount
        .checked_add(fee)
        .expect("payment amount + fee fits in Amount");
    let expected_after = expected_before
        .checked_sub(debit)
        .expect("sender Account holds enough balance for chaos payment");
    let target = recipient(recipient_tag);
    let target_meta = StealthMetaAddress::from_uri(&target).expect("valid recipient stealth URI");

    let net_seed = load_wallet_seed(wallet).expect("read user wallet seed");
    let mut kp = account_keypair(&net_seed);
    let from = kp.address();
    assert_eq!(from, *sender_addr, "wallet seed matches sender_addr");

    let nonce = via_candidates
        .iter()
        .find_map(|&n| {
            match rpc_call(
                net.addr(n),
                &NodeRpcRequest::GetAccount { address: from },
                Duration::from_secs(2),
            ) {
                Ok(NodeRpcResponse::AccountInfo {
                    found: true, nonce, ..
                }) => Some(nonce),
                _ => None,
            }
        })
        .expect("at least one candidate node reports sender nonce");

    let eph_seed = domain_hash(
        "XCR.CHAOS.EPH.V1",
        &[&net_seed, &nonce.to_le_bytes(), recipient_tag.as_bytes()],
    )
    .0;
    let (stealth_out, _, _) = derive_stealth_output_with_memo_key(&target_meta, &eph_seed)
        .expect("derive stealth output for chaos payment");
    let (value_commitment, commitment) =
        xcr_consensus::plaintext_fast_transfer_commitment(&from, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier: None,
    };
    let tx_id = xcr_consensus::tx_signing_digest(&NETWORK.chain_domain(), &kind);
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

    let mut last_issue = String::new();
    for attempt in 0..8usize {
        if via_candidates
            .iter()
            .any(|&n| net.balance(sender_addr, n) == Some(expected_after))
        {
            return expected_after;
        }
        let via = via_candidates[attempt % via_candidates.len()];
        match rpc_call(net.addr(via), &req, Duration::from_secs(10)) {
            Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => {
                return expected_after;
            }
            Ok(other) => {
                last_issue = format!("attempt {attempt} via node {via} returned {other:?}");
            }
            Err(err) => {
                last_issue = format!("attempt {attempt} via node {via} errored: {err}");
            }
        }
        thread::sleep(Duration::from_millis(200));
    }

    if via_candidates
        .iter()
        .any(|&n| net.balance(sender_addr, n) == Some(expected_after))
    {
        return expected_after;
    }
    panic!("1-RTT payment to {recipient_tag} did not finalize: {last_issue}");
}

fn assert_wal_header_on_disk(wal_path: &Path) {
    let raw = fs::read(wal_path)
        .unwrap_or_else(|e| panic!("failed reading WAL {}: {e}", wal_path.display()));
    assert!(
        raw.len() >= WAL_MAGIC.len() && &raw[..WAL_MAGIC.len()] == WAL_MAGIC,
        "WAL {} does not carry XCRWAL02 magic (len={})",
        wal_path.display(),
        raw.len()
    );
}

/// Reads `node`'s live `credit.wal`, waiting one seal if an epoch-50 checkpoint compaction just
/// replaced the file without an `OpenSeal` frame yet.
fn snapshot_node_wal_for_shadow(net: &Testnet, node: usize, timeout: Duration) -> Vec<u8> {
    let wal_path = net.data_dir(node).join("credit.wal");
    for _ in 0..2 {
        let raw = wait_for("read non-empty XCRWAL02 file", timeout, || {
            let bytes = fs::read(&wal_path).ok()?;
            (bytes.len() > WAL_MAGIC.len() + WAL_FRAME_HEADER_BYTES + WAL_FRAME_CHECKSUM_BYTES
                && &bytes[..WAL_MAGIC.len()] == WAL_MAGIC)
                .then_some(bytes)
        });
        if wal_contains_multiple_frames(&raw) {
            return raw;
        }
        let running = net.running();
        net.wait_for_sealed_epochs(&running, 1, timeout);
    }
    fs::read(&wal_path).expect("read credit.wal after sealed epoch")
}

/// Returns the byte offset immediately after Frame 1 if `raw` holds `XCRWAL01` and at least two
/// complete frames.
fn first_frame_end(raw: &[u8]) -> Option<usize> {
    if raw.len() < WAL_MAGIC.len() + WAL_FRAME_HEADER_BYTES + WAL_FRAME_CHECKSUM_BYTES {
        return None;
    }
    if &raw[..WAL_MAGIC.len()] != WAL_MAGIC {
        return None;
    }
    let len_offset = WAL_MAGIC.len() + 8;
    let payload_len = u32::from_le_bytes(raw[len_offset..len_offset + 4].try_into().ok()?) as usize;
    let end = WAL_MAGIC
        .len()
        .checked_add(WAL_FRAME_HEADER_BYTES)?
        .checked_add(payload_len)?
        .checked_add(WAL_FRAME_CHECKSUM_BYTES)?;
    (end + WAL_FRAME_HEADER_BYTES + WAL_FRAME_CHECKSUM_BYTES <= raw.len()).then_some(end)
}

fn wal_contains_multiple_frames(raw: &[u8]) -> bool {
    first_frame_end(raw).is_some()
}

/// Exercises Phase 4:
/// 1. `<bin> --self-check` exits `0` with `SELF_CHECK_OK`.
/// 2. `<bin> --shadow-replay <healthy.wal> --network devnet --from-epoch 0` replays the real node
///    WAL read-only and emits verified `SHADOW_CHECKPOINT v1` lines without error.
/// 3. Both a truncated sequence-corrupted WAL copy and a truncated header-corrupted WAL copy are
///    deterministically rejected by `--shadow-replay` with non-zero exit status and `SHADOW_FAILED`.
fn rehearse_canary_self_check_and_shadow_replay(
    net: &Testnet,
    scratch: &ScratchDir,
    round: usize,
    timeout: Duration,
) {
    let bin = node_binary();

    // 1. Canary preflight `--self-check`:
    let self_check = Command::new(bin)
        .arg("--self-check")
        .stdin(Stdio::null())
        .output()
        .expect("invoke xcr-testnet-node --self-check");
    let banner = String::from_utf8_lossy(&self_check.stdout);
    assert!(
        self_check.status.success() && banner.trim_start().starts_with("SELF_CHECK_OK "),
        "--self-check failed ({}): stdout={banner:?}, stderr={:?}",
        self_check.status,
        String::from_utf8_lossy(&self_check.stderr)
    );

    // 2. Healthy WAL `--shadow-replay`:
    let mut raw_wal = snapshot_node_wal_for_shadow(net, 0, timeout);
    let healthy_wal = scratch.path().join(format!("shadow-healthy-r{round}.wal"));
    fs::write(&healthy_wal, &raw_wal).expect("write temporary healthy WAL copy");

    let mut healthy_passed = false;
    for attempt in 0..2 {
        let mut child = Command::new(bin)
            .args([
                "--shadow-replay",
                &healthy_wal.display().to_string(),
                "--network",
                "devnet",
                "--from-epoch",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn --shadow-replay on healthy WAL copy");

        let stdout = child.stdout.take().expect("capture shadow-replay stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let wait_window = Duration::from_secs(6);
        let deadline = Instant::now() + wait_window;
        let mut saw_checkpoint = false;
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(line) => {
                    assert!(
                        !line.starts_with("SHADOW_FAILED")
                            && !line.starts_with("SHADOW_MONEY_RULE_BROKEN"),
                        "healthy WAL rejected by --shadow-replay: {line}"
                    );
                    if line.starts_with("SHADOW_CHECKPOINT v1 ")
                        && line.contains("epoch=")
                        && line.contains("root=")
                    {
                        saw_checkpoint = true;
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        panic!("healthy --shadow-replay exited unexpectedly with {status}");
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        if saw_checkpoint {
            assert!(
                child.try_wait().expect("poll shadow child").is_none(),
                "healthy --shadow-replay process exited prematurely"
            );
            let _ = child.kill();
            let _ = child.wait();
            healthy_passed = true;
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
        if attempt == 0 {
            // If node 0 had just compacted at an epoch-50 boundary without an OpenSeal yet,
            // advance one epoch and re-snapshot.
            let running = net.running();
            net.wait_for_sealed_epochs(&running, 1, timeout);
            raw_wal = snapshot_node_wal_for_shadow(net, 0, timeout);
            fs::write(&healthy_wal, &raw_wal).expect("refresh healthy WAL copy");
        }
    }
    assert!(
        healthy_passed,
        "healthy WAL copy did not emit SHADOW_CHECKPOINT during --shadow-replay"
    );

    // 3. Truncated / corrupted WAL copies must deterministically fail with non-zero exit status:
    let frame1_end = first_frame_end(&raw_wal).expect("healthy WAL has at least two frames");
    let mut truncated_seq_gap = Vec::with_capacity(raw_wal.len() - (frame1_end - WAL_MAGIC.len()));
    truncated_seq_gap.extend_from_slice(WAL_MAGIC);
    truncated_seq_gap.extend_from_slice(&raw_wal[frame1_end..]);
    let seq_gap_path = scratch
        .path()
        .join(format!("shadow-truncated-seq-r{round}.wal"));
    fs::write(&seq_gap_path, &truncated_seq_gap).expect("write truncated sequence-gap WAL");

    let half_len = (raw_wal.len() / 2).max(WAL_MAGIC.len() + 8);
    let mut truncated_corrupt_hdr = raw_wal[..half_len.min(raw_wal.len())].to_vec();
    truncated_corrupt_hdr[4] ^= 0xFF;
    let corrupt_hdr_path = scratch
        .path()
        .join(format!("shadow-truncated-hdr-r{round}.wal"));
    fs::write(&corrupt_hdr_path, &truncated_corrupt_hdr)
        .expect("write truncated corrupted-header WAL");

    for damaged_path in [&seq_gap_path, &corrupt_hdr_path] {
        let mut child = Command::new(bin)
            .args([
                "--shadow-replay",
                &damaged_path.display().to_string(),
                "--network",
                "devnet",
                "--from-epoch",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn --shadow-replay on damaged WAL copy");

        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(s) = child.try_wait().expect("poll damaged shadow-replay") {
                break s;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "damaged WAL {} did not fail within 10s",
                    damaged_path.display()
                );
            }
            thread::sleep(Duration::from_millis(25));
        };
        let out = child
            .wait_with_output()
            .expect("collect damaged shadow-replay output");
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(
            !status.success(),
            "damaged WAL {} unexpectedly succeeded ({status}): {stdout_str}",
            damaged_path.display()
        );
        assert!(
            stdout_str.contains("SHADOW_FAILED") || stdout_str.contains("SHADOW_MONEY_RULE_BROKEN"),
            "damaged WAL {} exited {status} without failure marker: stdout={stdout_str:?}",
            damaged_path.display()
        );
    }
}

/// Three devnet nodes stay locked at Epoch 0 until the rehearsal header chain is submitted over
/// the authenticated loopback `UnlockGenesisWithHeaders` admin RPC (`17 H-10`), then unlock live
/// (gossiping `AnnounceGenesisProof` across peers) and seal together.
fn rehearse_bitcoin_genesis_standby(epoch_ms: u64, timeout: Duration) {
    let mut cfg = Config::new("genesis-standby", 3);
    cfg.founders = 3;
    cfg.min_quorum_peers = 3;
    cfg.epoch_ms = epoch_ms;
    cfg.rehearse_genesis_standby = true;
    let net = Testnet::start(cfg);
    let all = net.all();
    thread::sleep(Duration::from_millis(epoch_ms.saturating_mul(3).max(2_000)));
    for &i in &all {
        let status = net
            .status(i)
            .unwrap_or_else(|| panic!("node {i} did not answer during genesis standby"));
        assert_eq!(
            status.epoch.0, 0,
            "node {i} left standby before the header chain"
        );
        assert!(
            status.circulating_supply.is_zero(),
            "node {i} minted during standby"
        );
        assert!(
            net.log(i).contains("devnet rehearsal standby"),
            "node {i} did not log genesis standby:\n{}",
            net.log(i)
        );
    }
    let proof = xcr_consensus::VerifiableGenesisBeacon::devnet_rehearsal_genesis_proof();
    // Submit the Bitcoin header chain through the real `UnlockGenesisWithHeaders` admin RPC
    // authenticated by node 0's loopback `admin.cookie`; node 0 verifies it live and gossips
    // `AnnounceGenesisProof` to peers 1 and 2 with zero manual disk writes or restarts (`17 H-10`).
    xcr_sdk::set_explicit_admin_cookie_path(Some(net.data_dir(0).join("admin.cookie")));
    let rpc_res = xcr_wallet::vault::unlock_genesis_with_headers(proof.headers, net.addr(0));
    xcr_sdk::set_explicit_admin_cookie_path(None);
    match rpc_res.expect("UnlockGenesisWithHeaders admin RPC must succeed") {
        NodeRpcResponse::GenesisUnlocked { unlocked: true, .. } => {}
        other => panic!("expected GenesisUnlocked {{ unlocked: true }}, got {other:?}"),
    }
    net.wait_for_epoch(&all, 1, timeout);
    let agreed = net.wait_for_agreement(&all, timeout);
    assert!(
        agreed.epoch.0 >= 1,
        "rehearsal nodes did not seal after the header chain"
    );
    assert!(
        !agreed.circulating_supply.is_zero(),
        "epoch 0 seal should pay the rehearsal miners"
    );
    for &i in &all {
        let log = net.log(i);
        assert!(
            log.contains("[GENESIS] Mainnet Epoch 0 unlocked:")
                || log.contains(
                    "devnet rehearsal Epoch 0 unlocked from the rehearsal Bitcoin header chain"
                ),
            "node {i} did not log the rehearsal unlock:\n{log}"
        );
        assert!(
            net.data_dir(i).join("genesis_headers.bin").is_file(),
            "node {i} must durably persist verified genesis_headers.bin after RPC/gossip unlock"
        );
    }
}

/// Waits until every node's seal file has dropped epochs `1..7` after the handover to checkpoint 8.
fn assert_checkpoint_handover_pruned(net: &Testnet, nodes: &[usize], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let sample = xcr_node::mesh_node::retained_seal_epochs(&net.data_dir(nodes[0]));
        let pruned = sample.contains(&0)
            && sample.contains(&8)
            && (1..8).all(|epoch| !sample.contains(&epoch));
        if pruned {
            for &i in nodes {
                let epochs = xcr_node::mesh_node::retained_seal_epochs(&net.data_dir(i));
                assert!(
                    epochs.contains(&8) && (1..8).all(|epoch| !epochs.contains(&epoch)),
                    "node {i} still holds interior seals after the checkpoint handover: {epochs:?}"
                );
            }
            return;
        }
        assert!(
            Instant::now() < deadline,
            "checkpoint handover did not prune interior seals; node {} kept {sample:?}",
            nodes[0]
        );
        thread::sleep(Duration::from_millis(250));
    }
}

/// Mints a real 5-gate [`xcr_node::self_update::MaySwapBinary`] capability token via
/// [`xcr_node::self_update::authorize_binary_swap`], installs it atomically via
/// [`xcr_node::self_update::install_authorized_executable`], counts two failed boots to trigger
/// rollback, verifies previous bytes return, AND confirms `releases/rolled_back.txt` permanently
/// blocks re-installation of the rolled-back build (`17 H-10`, `SC-CRIT-01`, `SC-CRIT-02`).
fn rehearse_staged_binary_swap_and_rollback(scratch: &ScratchDir) {
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_node::self_update::{
        AutoUpdateMode, EPOCH_SECS, NodeSwarmUpdater, NoticePeriodAndRolloutGate,
        ShadowReplayEvidence, SwapAuthorizationError, SwarmChunkAssembler, TrialConductGate,
        authorize_binary_swap, constitution::node_money_report, install_authorized_executable,
        rollback_unhealthy_boot,
    };
    use xcr_primitives::{Address, EpochId, Hash32};
    use xcr_release::{
        BinaryChunkTree, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
        PlatformTarget, ReleaseAuthority, ReleaseAuthorityPhase, ReleaseHandoverRules,
        ReleaseInstallContext, ReleaseSignalTally, SealedComputeWindow,
    };
    use xcr_wire_protocol::update_abi::{
        MIN_SHADOW_SEALS, ShadowCheckpointLine, format_self_check_ok, format_shadow_alive,
        format_shadow_checkpoint,
    };

    let target = PlatformTarget::current().expect("current platform target must be supported");
    let dir = scratch.path().join("canary-swap");
    fs::create_dir_all(&dir).expect("create canary swap directory");
    let exe = dir.join("node.exe");
    let previous = b"PREVIOUS-NODE-BYTES".to_vec();
    fs::write(&exe, &previous).expect("write previous executable bytes");

    let rel_seed = [0x67u8; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let proto_ver = rules.max_known_version();
    let build = xcr_primitives::BUILD_NUMBER.saturating_add(9_001);
    let candidate_bytes = vec![0xC4u8; NODE_RELEASE_CHUNK_BYTES + 2_048];
    let art = NodeBinaryArtifact::from_binary(target, &candidate_bytes, None)
        .expect("build release artifact");
    let tree = BinaryChunkTree::build(&candidate_bytes).expect("build chunk Merkle tree");
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{build}.0"),
        build,
        proto_ver,
        1,
        Some(120),
        10,
        "chaos soak 5-gate MaySwapBinary rehearsal",
        vec![art],
    )
    .expect("sign test NodeReleaseManifest");

    let mut assembler = SwarmChunkAssembler::from_node_manifest(&manifest, &authority, target)
        .expect("init SwarmChunkAssembler");
    for idx in 0..tree.total_chunks() {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(candidate_bytes.len());
        let proof = tree.prove(idx).expect("chunk proof");
        assembler
            .ingest_chunk(idx, candidate_bytes[start..end].to_vec(), &proof)
            .expect("ingest verified chunk");
    }
    assert!(assembler.is_complete());

    let self_check_stdout = format_self_check_ok(&manifest.version, build);
    let challenge = Hash32([0x33; 32]);
    let constitution_lines = node_money_report(&challenge);
    let mut expected_checkpoints = Vec::with_capacity(MIN_SHADOW_SEALS as usize);
    let mut observed_shadow_lines = vec![format_shadow_alive(1)];
    for i in 0..MIN_SHADOW_SEALS {
        let cp = ShadowCheckpointLine {
            epoch: 11 + i,
            state_root: Hash32([i as u8; 32]),
            circulating_bits: 1_000_000 + u128::from(i),
            burned_bits: 100,
            pool_bits: 50_000,
            pockets_bits: 900_000,
            stealth_bits: 50_000,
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
    let local_address = Address([0x55; 32]);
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
    let announced_epoch = 10u64;
    let rollout_gate = NoticePeriodAndRolloutGate::for_manifest_at_epoch(
        announced_epoch.saturating_mul(EPOCH_SECS),
        announced_epoch,
        MIN_SHADOW_SEALS.saturating_mul(EPOCH_SECS),
        &manifest,
    );
    let token = authorize_binary_swap(
        &manifest,
        &install_ctx,
        &rollout_gate,
        &local_address,
        unlock_epoch.saturating_mul(EPOCH_SECS),
        target,
        &assembler,
        &self_check_stdout,
        &shadow_evidence,
    )
    .expect("5-gate authorize_binary_swap must mint MaySwapBinary token");

    install_authorized_executable(&token, &exe, &dir)
        .expect("install authorized executable via MaySwapBinary");
    assert_eq!(
        fs::read(&exe).expect("read staged executable"),
        candidate_bytes
    );
    assert!(!rollback_unhealthy_boot(&dir, &exe).expect("count the first failed boot"));
    assert!(!rollback_unhealthy_boot(&dir, &exe).expect("count the second failed boot"));
    assert!(rollback_unhealthy_boot(&dir, &exe).expect("roll back after two failed boots"));
    assert_eq!(
        fs::read(&exe).expect("read rolled-back executable"),
        previous
    );

    // Durable rollback quarantine (`releases/rolled_back.txt`) MUST persist and block re-install!
    let rolled_back_file = dir.join("releases").join("rolled_back.txt");
    let rolled_back_text =
        fs::read_to_string(&rolled_back_file).expect("releases/rolled_back.txt must be written");
    assert!(
        rolled_back_text
            .lines()
            .any(|l| l.trim() == build.to_string()),
        "rolled_back.txt must record rolled-back build {build}: {rolled_back_text:?}"
    );
    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        local_address,
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert!(
        updater.rolled_back_builds().contains(&build),
        "reopened NodeSwarmUpdater must load rolled-back build {build} from releases/rolled_back.txt"
    );
    let _ = updater.ingest_manifest(&manifest.to_manifest_text(), unlock_epoch);
    assert!(
        matches!(
            updater.authorize_swap(build, unlock_epoch, &rules),
            Err(SwapAuthorizationError::TrialConductNotHealthy(_))
        ),
        "rolled-back build {build} must be permanently refused by authorize_swap"
    );
}

/// Executes the multi-process adversarial launch and recovery chaos soak.
pub fn run_chaos_launch_soak(cfg: ChaosSoakConfig) -> ChaosSoakReport {
    assert!(
        (5..=12).contains(&cfg.nodes),
        "ChaosSoakConfig::nodes must be in 5..=12 (got {})",
        cfg.nodes
    );
    assert!(
        cfg.rounds >= 1,
        "ChaosSoakConfig::rounds must be >= 1 (got {})",
        cfg.rounds
    );
    assert!(
        cfg.epoch_ms >= 200,
        "ChaosSoakConfig::epoch_ms must be >= 200ms (got {})",
        cfg.epoch_ms
    );
    assert!(
        cfg.packet_loss_ppm < 1_000_000,
        "ChaosSoakConfig::packet_loss_ppm must be < 1_000_000 (got {})",
        cfg.packet_loss_ppm
    );

    let timeout = phase_timeout_for(cfg.epoch_ms);
    rehearse_bitcoin_genesis_standby(cfg.epoch_ms, timeout);
    let genesis_standby_unlocked = true;
    let scratch = ScratchDir::new("wallets-and-shadow");

    // =========================================================================
    // Phase 1 — Genesis Epoch-0 unlock & latecomer catch-up
    // =========================================================================
    let mut net_cfg = Config::new("chaos-launch-soak", cfg.nodes);
    net_cfg.founders = 3;
    net_cfg.min_quorum_peers = 3;
    net_cfg.epoch_ms = cfg.epoch_ms;

    let mut net = Testnet::start(net_cfg);
    let all = net.all();
    let latecomers: Vec<usize> = (3..cfg.nodes).collect();
    net.wait_for_epoch(&latecomers, 1, timeout);
    let initial = net.wait_for_agreement(&all, timeout);
    assert!(
        initial.epoch.0 >= 1,
        "latecomer nodes did not catch up to Epoch >= 1"
    );
    assert_ne!(initial.state_root, Hash32::ZERO);

    // Open two user Accounts (`alice` via founder node 0, `bob` via latecomer node 3) with zero
    // synthetic grant, then fund both from distinct miners' earned PoNC rewards so every single
    // bit in circulation is accounted for by real epoch settlements.
    let (alice_wallet, alice_addr) =
        open_zero_grant_user_wallet(&net, &scratch, "alice", [0xA5; 32], 0);
    let (bob_wallet, bob_addr) = open_zero_grant_user_wallet(&net, &scratch, "bob", [0xB6; 32], 3);

    let user_funding = xcr(10);
    let (miner_a, miner_b) = wait_for_two_funded_miners(&net, &all, xcr(12), timeout);
    fund_user_from_miner_rewards(&net, miner_a, alice_addr, user_funding, 0);
    fund_user_from_miner_rewards(&net, miner_b, bob_addr, user_funding, 3);

    let mut alice_balance = user_funding;
    let mut bob_balance = user_funding;
    net.wait_for_balance(&alice_addr, alice_balance, &all, timeout);
    net.wait_for_balance(&bob_addr, bob_balance, &all, timeout);

    // Seal one clean epoch with all `cfg.nodes` active so latecomers are full members of the
    // PoNC signing committee before link impairment and partitions begin.
    net.wait_for_sealed_epochs(&all, 1, timeout);
    let phase1_settled = net.wait_for_agreement(&all, timeout);
    assert_checkpoint_handover_pruned(&net, &all, timeout);
    let seal_chain_pruned = true;

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let pay_step = Amount::from_bits(BITS_PER_CREDIT / 40); // 0.025 XCR per payment
    let mut expected_tx_count = phase1_settled.finalized_tx_count;
    let mut wal_crash_restarts = 0usize;
    let mut canary_shadow_replay_verified = false;

    let minority_len = if cfg.nodes >= 10 { 2 } else { 1 };
    let majority: Vec<usize> = (0..cfg.nodes - minority_len).collect();
    let minority: Vec<usize> = (cfg.nodes - minority_len..cfg.nodes).collect();

    for round in 0..cfg.rounds {
        if round > 0 {
            // Re-verify Phase 1 cluster alignment at the top of each soak round and replenish
            // user Accounts from earned miner rewards if a long multi-hundred-round soak drains
            // either Account below 1 XCR.
            let round_start = net.wait_for_agreement(&all, timeout);
            assert!(round_start.epoch.0 >= 1);
            if alice_balance < xcr(1) || bob_balance < xcr(1) {
                let (m_a, m_b) = wait_for_two_funded_miners(&net, &all, xcr(12), timeout);
                if alice_balance < xcr(1) {
                    fund_user_from_miner_rewards(&net, m_a, alice_addr, user_funding, 0);
                    alice_balance = alice_balance.saturating_add(user_funding);
                    expected_tx_count += 1;
                    net.wait_for_balance(&alice_addr, alice_balance, &all, timeout);
                }
                if bob_balance < xcr(1) {
                    fund_user_from_miner_rewards(&net, m_b, bob_addr, user_funding, 3);
                    bob_balance = bob_balance.saturating_add(user_funding);
                    expected_tx_count += 1;
                    net.wait_for_balance(&bob_addr, bob_balance, &all, timeout);
                }
            }
        }

        // =====================================================================
        // Phase 2 — 25% UDP packet loss + asymmetric partition & 1-RTT payments
        // =====================================================================
        let counts_before = net.relay().counts();
        let epoch_at_impairment = majority
            .iter()
            .filter_map(|&i| net.epoch(i))
            .max()
            .expect("majority nodes answer local status before impairment");
        net.set_conditions(LinkConditions {
            latency: Duration::from_millis(cfg.latency_ms),
            jitter: Duration::from_millis(cfg.jitter_ms),
            loss_ppm: cfg.packet_loss_ppm,
        });
        net.partition(&[&majority, &minority]);
        let isolated_epochs: Vec<u64> = minority
            .iter()
            .map(|&i| net.epoch(i).expect("isolated node answers local status"))
            .collect();

        // 1. Seal a full epoch across the majority partition under 25% UDP packet loss while the
        //    minority partition remains isolated.
        net.wait_for_epoch(&majority, epoch_at_impairment + 1, timeout);

        for (idx, &iso) in minority.iter().enumerate() {
            let now_epoch = net.epoch(iso).expect("isolated node still answers status");
            assert!(
                now_epoch <= isolated_epochs[idx] + 1,
                "isolated minority node {iso} sealed epochs alone: {} -> {now_epoch}",
                isolated_epochs[idx]
            );
        }

        // 2. Execute a real 1-RTT Bulletproof payment (`Testnet::pay`) across the majority
        //    committee while 25% UDP packet loss and the partition remain active.
        alice_balance = submit_1rtt_payment(
            &net,
            &alice_wallet,
            &alice_addr,
            alice_balance,
            &format!("chaos-phase2-r{round}"),
            pay_step,
            fee,
            &majority,
        );
        expected_tx_count += 1;

        if cfg.packet_loss_ppm > 0 {
            wait_for("impairment relay drops packets under loss", timeout, || {
                (net.relay().counts().lost > counts_before.lost).then_some(())
            });
        }
        wait_for("impairment relay cuts partitioned packets", timeout, || {
            (net.relay().counts().cut > counts_before.cut).then_some(())
        });

        net.heal();
        net.set_conditions(LinkConditions::PERFECT);

        net.wait_for_balance(&alice_addr, alice_balance, &all, timeout);
        let healed = net.wait_for_agreement(&all, timeout);
        assert_eq!(healed.finalized_tx_count, expected_tx_count);
        // Seal one post-heal epoch so the previously isolated minority node re-enters the active
        // committee with fresh PoNC shares before Phase 3 crashes begin.
        net.wait_for_sealed_epochs(&all, 1, timeout);
        net.wait_for_agreement(&all, timeout);

        // =====================================================================
        // Phase 3 — Hard SIGKILL mid-epoch WAL crash & restart
        // =====================================================================
        // Under strict `floor(2W / 3) + 1` BFT quorum thresholds, `>= 7` nodes tolerate two
        // simultaneous hard crashes (`>= 5/7 = 71.4%` surviving), whereas `5..=6` nodes (`f = 1`)
        // execute back-to-back mid-epoch hard crashes of node 0 and node 2 so each crash tests
        // live 1-RTT payment finality, epoch sealing, and on-disk `XCRWAL01` replay recovery.
        if cfg.nodes >= 7 {
            net.kill(0);
            net.kill(2);
            let surviving = net.running();
            bob_balance = submit_1rtt_payment(
                &net,
                &bob_wallet,
                &bob_addr,
                bob_balance,
                &format!("chaos-phase3-simul-r{round}"),
                pay_step,
                fee,
                &[1, 3],
            );
            expected_tx_count += 1;
            net.wait_for_sealed_epochs(&surviving, 1, timeout);

            assert_wal_header_on_disk(&net.data_dir(0).join("credit.wal"));
            assert_wal_header_on_disk(&net.data_dir(2).join("credit.wal"));
            net.restart(0);
            net.restart(2);
            wal_crash_restarts += 2;

            let recovered = net.wait_for_agreement(&all, timeout);
            assert_eq!(recovered.finalized_tx_count, expected_tx_count);
            net.wait_for_balance(&bob_addr, bob_balance, &all, timeout);
        } else {
            for (crashed, via_survivor, tag_suffix) in
                [(0usize, 1usize, "a"), (2usize, 3usize, "b")]
            {
                net.kill(crashed);
                let surviving = net.running();
                bob_balance = submit_1rtt_payment(
                    &net,
                    &bob_wallet,
                    &bob_addr,
                    bob_balance,
                    &format!("chaos-phase3-{tag_suffix}-r{round}"),
                    pay_step,
                    fee,
                    &[via_survivor],
                );
                expected_tx_count += 1;
                net.wait_for_sealed_epochs(&surviving, 1, timeout);

                assert_wal_header_on_disk(&net.data_dir(crashed).join("credit.wal"));
                net.restart(crashed);
                wal_crash_restarts += 1;

                let recovered = net.wait_for_agreement(&all, timeout);
                assert_eq!(recovered.finalized_tx_count, expected_tx_count);
                net.wait_for_balance(&bob_addr, bob_balance, &all, timeout);
            }
        }

        // =====================================================================
        // Phase 4 — Staged self-update canary & `--shadow-replay` WAL gate
        // =====================================================================
        rehearse_canary_self_check_and_shadow_replay(&net, &scratch, round, timeout);
        canary_shadow_replay_verified = true;

        // =====================================================================
        // Phase 5 — Bit-exact quorum convergence & supply conservation audit
        // =====================================================================
        // Each payment fee routes 15% into the SecurityEndurancePool and burns 15% at its epoch
        // seal, with the Endurance Pool dripping back to miner Accounts at subsequent seals.
        // Sealing 3 clean epochs ensures all unsettled fees have settled and Endurance Pool drips
        // have executed before auditing bit-exact cluster supply conservation across every node.
        net.wait_for_sealed_epochs(&all, 3, timeout);
        assert_cluster_supply_conservation(&net, &all, expected_tx_count, timeout);
    }

    rehearse_staged_binary_swap_and_rollback(&scratch);
    let binary_canary_rolled_back = true;

    let (agreed, supply_delta_conserved) =
        assert_cluster_supply_conservation(&net, &all, expected_tx_count, timeout);
    let counts_end = net.relay().counts();
    let dropped_packets = counts_end.lost.saturating_add(counts_end.cut);
    if cfg.packet_loss_ppm > 0 {
        assert!(
            counts_end.lost > 0,
            "expected random packet drops under loss_ppm={}",
            cfg.packet_loss_ppm
        );
    }
    assert!(
        dropped_packets > 0,
        "expected non-zero dropped packets across chaos soak"
    );

    ChaosSoakReport {
        final_epoch: agreed.epoch.0,
        finalized_tx_count: agreed.finalized_tx_count,
        final_state_root: agreed.state_root,
        circulating_supply: agreed.circulating_supply,
        total_burned: agreed.total_burned,
        dropped_packets,
        wal_crash_restarts,
        canary_shadow_replay_verified,
        genesis_standby_unlocked,
        seal_chain_pruned,
        binary_canary_rolled_back,
        supply_delta_conserved,
    }
}

/// Audits `GetSupplyAndContractsSummary` across every node at a single agreed `(epoch,
/// finalized_tx_count, state_root)` snapshot, repeating if an epoch boundary occurs mid-sweep.
fn assert_cluster_supply_conservation(
    net: &Testnet,
    all: &[usize],
    expected_tx_count: u64,
    timeout: Duration,
) -> (crate::NodeStatus, bool) {
    let deadline = Instant::now() + timeout;
    loop {
        let before = net.wait_for_agreement(all, timeout);
        let mut summaries = Vec::with_capacity(all.len());
        let mut all_answered = true;
        for &i in all {
            match rpc_call(
                net.addr(i),
                &NodeRpcRequest::GetSupplyAndContractsSummary,
                Duration::from_secs(5),
            ) {
                Ok(resp @ NodeRpcResponse::SupplyAndContractsSummary { .. }) => {
                    summaries.push((i, resp));
                }
                _ => {
                    all_answered = false;
                    break;
                }
            }
        }
        let after = net.wait_for_agreement(all, timeout);
        if !all_answered || before != after {
            assert!(
                Instant::now() < deadline,
                "timed out capturing an atomic cluster supply snapshot across {all:?}"
            );
            thread::sleep(Duration::from_millis(50));
            continue;
        }

        assert_eq!(
            after.finalized_tx_count, expected_tx_count,
            "cluster finalized_tx_count mismatch"
        );
        assert!(
            !after.circulating_supply.is_zero(),
            "circulating_supply must be non-zero after sealed PoNC epochs"
        );
        assert!(
            !after.total_burned.is_zero(),
            "total_burned must be non-zero after fee-bearing 1-RTT payments"
        );

        let mut reference_totals: Option<(Amount, Amount, Amount)> = None;
        for (i, resp) in &summaries {
            let NodeRpcResponse::SupplyAndContractsSummary {
                accounts_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
                delta_conserved,
                ..
            } = *resp
            else {
                unreachable!("filtered to SupplyAndContractsSummary");
            };
            assert!(
                delta_conserved,
                "node {i} reported delta_conserved == false"
            );
            assert_eq!(
                circulating_supply, after.circulating_supply,
                "node {i} circulating_supply disagrees with status"
            );
            assert_eq!(
                total_burned, after.total_burned,
                "node {i} total_burned disagrees with status"
            );
            let totals = (accounts_total, stealth_utxos_total, locked_contracts_total);
            if let Some(expected) = reference_totals {
                assert_eq!(
                    totals, expected,
                    "node {i} supply breakdown disagrees with cluster snapshot"
                );
            } else {
                reference_totals = Some(totals);
            }
            let accounted = accounts_total
                .checked_add(stealth_utxos_total)
                .and_then(|s| s.checked_add(locked_contracts_total))
                .expect("accounted supply totals fit in Amount");
            let endurance_held = circulating_supply
                .checked_sub(accounted)
                .unwrap_or_else(|| {
                    panic!(
                        "node {i} accounted supply ({accounted:?}) exceeds circulating_supply ({circulating_supply:?}) at epoch {}",
                        after.epoch.0
                    )
                });
            // Every bit outside accounts + stealth + locked contracts after clean settled epochs
            // must be held strictly in the SecurityEndurancePool, which receives at most the 15%
            // endurance share (matching the 15% burned share) plus `< nodes` integer-division
            // payout remainder bits per epoch, and only decreases as it drips back to miner
            // Accounts.
            let max_endurance_bound = total_burned
                .bits()
                .saturating_add(u128::from(after.epoch.0).saturating_mul(all.len() as u128));
            assert!(
                endurance_held.bits() <= max_endurance_bound,
                "node {i} unaccounted supply ({endurance_held:?}) exceeds endurance inflow bound ({max_endurance_bound} bits) at epoch {}: \
                 accounts_total ({accounts_total:?}) + stealth_utxos_total ({stealth_utxos_total:?}) \
                 + locked_contracts_total ({locked_contracts_total:?}) = {accounted:?}, \
                 circulating_supply ({circulating_supply:?})",
                after.epoch.0
            );
        }

        return (after, true);
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use xcr_consensus::{
        BftDagEngine, DagVertex, MAX_EQUIVOCATION_VERTICES_PER_SLOT, NetworkProfile,
        QuorumCommittee, QuorumMember,
    };
    use xcr_crypto::{
        Keypair, SignatureScheme, StealthKeypair, StealthOutput,
        derive_stealth_output_with_memo_key, open_stealth_memo, seal_stealth_memo,
        verify_stealth_claim,
    };
    use xcr_p2p::P2pMessage;
    use xcr_primitives::{EpochId, Hash32};

    #[test]
    fn may_swap_binary_rollback_records_quarantine_and_blocks_reinstall() {
        let scratch = ScratchDir::new("may-swap-rollback");
        rehearse_staged_binary_swap_and_rollback(&scratch);
    }

    #[test]
    fn bft_dag_enforces_max_equivocation_vertices_per_slot_and_preserves_liveness() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let epoch = EpochId(3);
        let mut vals: Vec<Keypair> = (1u8..=4)
            .map(|s| Keypair::from_seed(SignatureScheme::Ed25519, [s; 32]))
            .collect();
        let committee = QuorumCommittee::new(
            epoch,
            vals.iter()
                .map(|kp| QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: 100,
                    wan_rtt_ms: 40,
                })
                .collect(),
        );
        let mut dag = BftDagEngine::new(committee, chain);

        // Byzantine validator 0 floods unreferenced equivocating vertices at round 0:
        // strictly bounded by `MAX_EQUIVOCATION_VERTICES_PER_SLOT` (4).
        for k in 0..=(MAX_EQUIVOCATION_VERTICES_PER_SLOT + 2) {
            let vtx = DagVertex::sign(
                chain,
                epoch,
                0,
                &mut vals[0],
                vec![],
                vec![Hash32([k as u8; 32])],
            )
            .expect("sign Byzantine equivocation vertex");
            let accepted = dag.insert_vertex(vtx);
            assert_eq!(
                accepted,
                k < MAX_EQUIVOCATION_VERTICES_PER_SLOT,
                "unreferenced equivocation #{k} must enforce MAX_EQUIVOCATION_VERTICES_PER_SLOT"
            );
        }

        // Honest 3-of-4 quorum (vals[1..4], weight 300 >= 267) still advances rounds 0..=2 and
        // commits a canonical 3-round anchor cleanly despite Byzantine equivocation spam!
        let mut r0_honest = Vec::new();
        for (idx, v) in vals[1..4].iter_mut().enumerate() {
            let vtx = DagVertex::sign(
                chain,
                epoch,
                0,
                v,
                vec![],
                vec![Hash32([0xA0 + idx as u8; 32])],
            )
            .expect("sign honest r0");
            r0_honest.push(vtx.id);
            assert!(dag.insert_vertex(vtx));
        }
        let anchor_id = r0_honest[0];
        let mut r1_honest = Vec::new();
        for v in &mut vals[1..4] {
            let vtx = DagVertex::sign(chain, epoch, 1, v, r0_honest.clone(), vec![])
                .expect("sign honest r1");
            r1_honest.push(vtx.id);
            assert!(dag.insert_vertex(vtx));
        }
        for v in &mut vals[1..4] {
            let vtx = DagVertex::sign(chain, epoch, 2, v, r1_honest.clone(), vec![])
                .expect("sign honest r2");
            assert!(dag.insert_vertex(vtx));
        }
        assert!(
            dag.is_committed_3round(&anchor_id),
            "honest 3-round anchor must commit despite Byzantine slot equivocation flood"
        );
    }

    #[test]
    fn multi_node_stealth_v3_gossip_output_receive_verifies_janus_and_decrypts() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let recipient_kp = StealthKeypair::from_seed(&[0x4Cu8; 32]);
        let recipient_meta = recipient_kp.meta_address();
        let recipient_account =
            Keypair::from_seed(SignatureScheme::Ed25519, [0x4Du8; 32]).address();

        // Node A derives V3 PQ stealth output + sealed memo and gossips `GossipStealthOutputV3`.
        let (out, _tweak, memo_key) =
            derive_stealth_output_with_memo_key(&recipient_meta, &[0x9Eu8; 32])
                .expect("derive V3 stealth output");
        let memo_encrypted = seal_stealth_memo(&memo_key, "invoice-v3-cross-node");
        let gossip = P2pMessage::GossipStealthOutputV3 {
            one_time_address: out.one_time_address,
            kem_ciphertext: out.kem_ciphertext.clone(),
            ephemeral_x25519: out.ephemeral_pub,
            view_tag: out.view_tag,
            memo_encrypted: memo_encrypted.clone(),
            janus_tag: out.janus_tag,
            out_ciphertext: out.out_ciphertext.clone(),
            epoch: EpochId(5),
        };
        let wire = gossip.try_encode().expect("encode GossipStealthOutputV3");
        let decoded = P2pMessage::decode(&wire).expect("decode GossipStealthOutputV3");
        let P2pMessage::GossipStealthOutputV3 {
            one_time_address,
            kem_ciphertext,
            ephemeral_x25519,
            view_tag,
            memo_encrypted: rx_memo,
            janus_tag,
            out_ciphertext,
            epoch,
        } = decoded
        else {
            panic!("expected GossipStealthOutputV3");
        };
        assert_eq!(epoch, EpochId(5));

        // Node B reconstructs `StealthOutput` including full `janus_tag` & `out_ciphertext`:
        // scanning verifies the Janus tag, recovers tweak + memo, and produces a valid claim!
        let rx_out = StealthOutput {
            one_time_address,
            ephemeral_pub: ephemeral_x25519,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
        };
        let (rx_tweak, rx_memo_key) = recipient_kp
            .scan_and_open_with_memo_key(&rx_out)
            .expect("recipient on Node B must scan and verify GossipStealthOutputV3");
        assert_eq!(
            open_stealth_memo(&rx_memo_key, &rx_memo).as_deref(),
            Some("invoice-v3-cross-node")
        );
        let claim =
            recipient_kp.sign_claim(&chain, &one_time_address, &recipient_account, &rx_tweak);
        assert!(verify_stealth_claim(
            &chain,
            &one_time_address,
            &recipient_account,
            &claim
        ));

        // A tampered Janus tag MUST be rejected cleanly on Node B!
        let mut forged = rx_out;
        forged.janus_tag[0] ^= 0x01;
        assert!(
            recipient_kp.scan_and_open_with_memo_key(&forged).is_none(),
            "tampered Janus tag in GossipStealthOutputV3 must fail scan"
        );
    }
}
