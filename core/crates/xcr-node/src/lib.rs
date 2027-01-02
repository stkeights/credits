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

#![forbid(unsafe_code)]

//! The node: peers, the epoch loop, payments, epoch seals, and the node's own wallet.
//!
//! Credits Desktop and Credits Console (`xcr-console`, both interactive TUI and headless server
//! mode) link this library directly. The requests a seal applies
//! live in `xcr-ledger-executor`. The release swarm, the executable swap, and the rollback live in
//! `xcr-self-update`.

pub mod logging;
pub mod mesh_node;
pub mod self_update;

pub use logging::{
    LOG_FORMAT_ENV, LogFormat, LogLevel, active_log_format, format_log_line, format_rfc3339_utc,
    json_escape, log_event, parse_log_format,
};

pub use xcr_ledger_executor::{
    account_ops, add_unsettled_fee, amm_pools, btc_genesis_fetch, burn_receipts, cancellable_sends,
    charge_split, conserving, contracts, cosigner_cancel, deposit_filter, drops, exchange,
    execute_onboarding_rpc_at, execute_polls_rpc_at, execute_pools_rpc_at, family, free_transfers,
    genesis_unlock, guardian, held_payments, inheritance, oracle_feeds, polls, pq_pool,
    refund_expired_held_payments, restricted_keys, vault,
};

pub use self_update::{
    AutoUpdateMode, RELEASE_AUTHORITY_ENV, active_release_authority, check_startup_boot_watchdog,
    current_node_auto_update_mode, execute_local_self_check, parse_release_authority,
    release_authority_for_network, run_preflight_self_check, set_node_auto_update_mode,
    set_node_release_authority_override,
};

pub use mesh_node::{
    DEFAULT_MAX_HOT_ACCOUNTS, FlowCountersSnapshot, GpuWorkerLimits, GpuWorkerProver,
    GpuZkBatchProver, LocalNodeTelemetrySnapshot, MAX_PEER_SESSIONS_PER_SUBNET,
    MAX_REWARD_POLICY_TARGETS, MeshPeerConfig, MiningSchedule, NETWORK_FILE, NatSummary,
    NodeRunOptions, NodeShutdownReason, PAY_TO_FILE, PAY_TO_POLICY_FILE,
    PEER_DISCOVERY_REFRESH_INTERVAL, PEERS_FILE, PeerTelemetryEntry, REWARD_POLICY_DOMAIN,
    RewardTarget, RewardTargetSpec, SignedRewardPolicy, auto_cutover_to_mainnet_enabled,
    check_data_folder_network, current_local_mining_schedule, current_local_minute_of_day,
    current_local_node_telemetry, current_ponc_miner_threads, format_utc_offset,
    gpu_zk_device_name, is_gpu_zk_boost_enabled, is_local_mining_active_now,
    is_local_mining_enabled, load_node_wallet_seed, load_reward_policy_from_dir,
    local_gpu_zk_evals_per_sec, local_ponc_epoch_weight, local_ponc_hashrate_hps,
    local_utc_offset_minutes, pay_to_bytes, pay_to_handle_bytes, pay_to_pubkey, pay_to_target,
    read_pay_to_target, register_gpu_zk_prover, resolve_epoch_reward_pubkey, reward_policy_digest,
    run_mesh_peer, run_mesh_peer_with_options, run_mesh_peer_with_reward_pubkey,
    save_reward_policy_to_dir, set_aside_refused_data_folder, set_auto_cutover_to_mainnet,
    set_devnet_genesis_standby_rehearsal, set_gpu_zk_boost_enabled, set_local_mining_enabled,
    set_local_mining_schedule, set_ponc_miner_threads, should_cutover_to_mainnet, start_gpu_worker,
};
pub use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
pub use xcr_crypto::format_payable_address as format_node_payable_address;
pub use xcr_primitives::{
    Address as NodeAddress, Amount as NodeAmount, EpochId as NodeEpochId,
    hex_encode as node_hex_encode,
};

/// The local devnet's genesis rules, which unit tests run contract handlers under.
#[cfg(test)]
pub(crate) fn test_genesis_rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(xcr_primitives::EpochId(0))
}

/// The network unit tests sign for: the local devnet's.
#[cfg(test)]
pub(crate) fn test_chain() -> xcr_primitives::ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}

/// Runs a single-node development network (`xcr-console daemon`).
///
/// This is a mesh node with no seed peers and a quorum of one, so it runs exactly the same
/// request handling, validation and storage code as a full network node. (It used to be a
/// separate implementation, which drifted from the mesh node; see
/// `docs/CODE_EFFICIENCY_AND_QUALITY.md`.)
pub fn run_node_daemon(bind_addr: SocketAddr, data_dir: &std::path::Path) -> std::io::Result<()> {
    run_mesh_peer(MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr,
        data_dir: data_dir.to_path_buf(),
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        // Contract operations run when an epoch is sealed, so a development network seals
        // every second: an operation is confirmed about as fast as a developer can ask.
        epoch_interval: Duration::from_secs(1),
        rules: None,
    })
}

pub use xcr_state_transition::account_ops::{
    MAX_TESTNET_STARTING_GRANT_XCR, capped_starting_grant,
};

use std::net::SocketAddr;
use std::time::Duration;

use xcr_crypto::format_payable_address;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::StateLeaf;
use xcr_wal_store::PersistentLedger;

/// Builds a compact `O(log N)` Merkle `LightAccountProof` RPC reply directly from
/// `ledger.state_tree`, binding `authenticated_root` to the canonical consensus
/// `ledger.state_merkle_root()` (`XCR.STORAGE.STATE_ROOT.V3`).
pub fn build_light_account_proof(ledger: &PersistentLedger, address: &Address) -> NodeRpcResponse {
    let authenticated_root = ledger.state_merkle_root();
    let proof = ledger.prove_account(address);
    light_account_proof_reply(authenticated_root, proof)
}

fn empty_public_key() -> xcr_crypto::PublicKey {
    xcr_crypto::PublicKey {
        scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::ZERO,
    }
}

fn light_account_proof_reply(
    authenticated_root: Hash32,
    proof: Option<(StateLeaf, xcr_state::RadixAccountProof)>,
) -> NodeRpcResponse {
    let (found, leaf, branch) = match proof {
        Some((leaf, branch)) => (true, Some(leaf), branch.to_bytes()),
        None => (false, None, Vec::new()),
    };
    NodeRpcResponse::LightAccountProof {
        found,
        authenticated_root,
        balance: leaf.map_or(Amount::ZERO, |l| l.balance),
        nonce: leaf.map_or(0, |l| l.nonce),
        daily_limit: leaf.map_or(Amount::ZERO, |l| l.daily_limit),
        daily_spent: leaf.map_or(Amount::ZERO, |l| l.daily_spent),
        current_day: leaf.map_or(0, |l| l.current_day),
        key_record_commitment: leaf.map_or(Hash32::ZERO, |l| l.key_record_commitment),
        public_key: leaf.map_or_else(empty_public_key, |l| l.public_key),
        last_touched_epoch: leaf.map_or(EpochId(0), |l| l.last_touched_epoch),
        inclusion_proof_bytes: branch,
    }
}

/// An `InspectResult` for `address`'s Account with its light-client proof, if it has one.
fn account_inspect_result(
    ledger: &PersistentLedger,
    address: Address,
    target_hex: String,
    epoch: EpochId,
) -> Option<NodeRpcResponse> {
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        key_record_commitment,
        public_key,
        last_touched_epoch,
        inclusion_proof_bytes,
    } = build_light_account_proof(ledger, &address)
    else {
        return None;
    };
    Some(NodeRpcResponse::InspectResult {
        kind: 1,
        target_hex,
        address,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        key_record_commitment,
        public_key,
        last_touched_epoch,
        epoch,
        authenticated_root,
        inclusion_proof_bytes,
    })
}

/// An `InspectResult` that names no Account: `kind` 2 for a finalized transaction, 0 for
/// nothing found.
fn bare_inspect_result(
    ledger: &PersistentLedger,
    kind: u8,
    target_hex: String,
    epoch: EpochId,
) -> NodeRpcResponse {
    NodeRpcResponse::InspectResult {
        kind,
        target_hex,
        address: Address::default(),
        balance: Amount::ZERO,
        nonce: 0,
        daily_limit: Amount::ZERO,
        daily_spent: Amount::ZERO,
        current_day: 0,
        key_record_commitment: Hash32::ZERO,
        public_key: empty_public_key(),
        last_touched_epoch: EpochId(0),
        epoch,
        authenticated_root: ledger.state_merkle_root(),
        inclusion_proof_bytes: Vec::new(),
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Computes inclusive `[low..=high]` 32-byte range bounds matching any `Hash32`/`Address`
/// whose lowercase 64-char hex encoding starts with `hex_part`.
fn hex_prefix_bounds_32(hex_part: &str) -> Option<([u8; 32], [u8; 32])> {
    let raw = hex_part.as_bytes();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let mut low = [0x00u8; 32];
    let mut high = [0xffu8; 32];
    let full_bytes = raw.len() / 2;
    for i in 0..full_bytes {
        let hi = decode_hex_nibble(raw[2 * i])?;
        let lo = decode_hex_nibble(raw[2 * i + 1])?;
        let byte = (hi << 4) | lo;
        low[i] = byte;
        high[i] = byte;
    }
    if raw.len() % 2 == 1 {
        let hi = decode_hex_nibble(raw[raw.len() - 1])?;
        low[full_bytes] = hi << 4;
        high[full_bytes] = (hi << 4) | 0x0f;
    }
    Some((low, high))
}

/// Resolves an Explorer/CLI `InspectQuery` (`address:…`, hex prefix Account, or `64-hex` `Tx ID`)
/// into a cryptographically verifiable `<256B` Merkle account proof or finalized transaction
/// confirmation.
pub fn handle_inspect_query(
    ledger: &PersistentLedger,
    active_epoch: EpochId,
    raw_query: &str,
) -> NodeRpcResponse {
    if let Some(norm) = xcr_contracts::handles::normalize_xcr_handle(raw_query)
        && let Some(h) = ledger.handles.get(&norm)
        && let Some(result) = account_inspect_result(
            ledger,
            h.owner,
            format!("@{}.xcr ({})", h.name, h.owner.short_hex()),
            active_epoch,
        )
    {
        return result;
    }

    let q = raw_query.trim().to_ascii_lowercase();
    if let Some(addr) = xcr_crypto::parse_payable_address(&q)
        && let Some(result) =
            account_inspect_result(ledger, addr, format_payable_address(&addr), active_epoch)
    {
        return result;
    }
    // Hex prefix lookup (raw hex only; labeled `address:` forms need a full checksum).
    let hex_part = q
        .strip_prefix("address:")
        .map(|rest| {
            if rest.len() > 8 {
                &rest[..rest.len().saturating_sub(8)]
            } else {
                rest
            }
        })
        .unwrap_or(&q);
    if hex_part.len() >= 6
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        && let Some((low, high)) = hex_prefix_bounds_32(hex_part)
    {
        if let Some((&found_addr, _)) = ledger
            .accounts
            .range(Address::from_bytes(low)..=Address::from_bytes(high))
            .next()
            && let Some(result) = account_inspect_result(
                ledger,
                found_addr,
                format_payable_address(&found_addr),
                active_epoch,
            )
        {
            return result;
        }

        if !q.starts_with("address:")
            && hex_part.len() >= 12
            && let Some(&tx_id) = ledger
                .finalized_txs
                .range(Hash32::from_bytes(low)..=Hash32::from_bytes(high))
                .next()
                .or_else(|| {
                    ledger
                        .spent_nullifiers
                        .range(Hash32::from_bytes(low)..=Hash32::from_bytes(high))
                        .next()
                })
        {
            return bare_inspect_result(ledger, 2, tx_id.to_hex(), active_epoch);
        }
    }

    bare_inspect_result(ledger, 0, String::new(), active_epoch)
}

#[cfg(test)]
mod key_rotation_inventory_tests;
#[cfg(test)]
mod key_rotation_tests;
#[cfg(test)]
mod offline_partition_heal_tests;

#[cfg(test)]
mod btc_genesis {
    pub(super) mod tests {
        use xcr_consensus::btc_genesis::{
            BITCOIN_MAINNET_HEADER_RULES, MAINNET_BTC_GENESIS_CHECKPOINT,
            MAINNET_CHECKPOINT_MAX_LEAD_SECS, MAINNET_CHECKPOINT_MIN_LEAD_SECS,
        };
        use xcr_consensus::{MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX};

        #[test]
        #[ignore = "mainnet readiness gate: run with --ignored (release.yml enforces it)"]
        fn mainnet_bitcoin_genesis_checkpoint_is_pinned() {
            let Some(checkpoint) = MAINNET_BTC_GENESIS_CHECKPOINT else {
                panic!(
                    "MAINNET_BTC_GENESIS_CHECKPOINT is not pinned: this build can never unlock Mainnet \
                     Epoch 0. Pin a Bitcoin block 24 to 48 hours older than {MAINNET_GENESIS_ISO8601} in \
                     xcr-protocol/crates/consensus/xcr-consensus/src/btc_genesis.rs before the final \
                     readiness release (docs/RELEASE_AND_OPERATIONS.md, \"Pinning the Bitcoin genesis checkpoint\")."
                );
            };
            checkpoint
                .check(&BITCOIN_MAINNET_HEADER_RULES, MAINNET_GENESIS_UNIX)
                .expect("the pinned checkpoint must be a valid Bitcoin Mainnet header");
            let lead = MAINNET_GENESIS_UNIX - u64::from(checkpoint.time());
            assert!(
                (MAINNET_CHECKPOINT_MIN_LEAD_SECS..=MAINNET_CHECKPOINT_MAX_LEAD_SECS)
                    .contains(&lead),
                "the pinned checkpoint is dated {lead}s before genesis; it must be between 12 and 72 hours before"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starting_grant_is_capped_and_zero_on_mainnet() {
        let huge = Amount::from_bits(u128::MAX / 2);
        let cap = Amount::from_credits(MAX_TESTNET_STARTING_GRANT_XCR).unwrap();
        let small = Amount::from_credits(5).unwrap();
        assert_eq!(
            capped_starting_grant(NetworkProfile::Mainnet, huge),
            Amount::ZERO
        );
        assert_eq!(
            capped_starting_grant(NetworkProfile::Mainnet, small),
            Amount::ZERO
        );
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            assert_eq!(capped_starting_grant(net, huge), cap);
            assert_eq!(capped_starting_grant(net, small), small);
        }
    }

    #[test]
    fn handle_inspect_query_resolves_contract_spent_nullifiers_after_da_p3_3() {
        let dir =
            std::env::temp_dir().join(format!("xcr_node_inspect_nullifier_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let contract_tx = Hash32([0xA5; 32]);
        ledger
            .append(xcr_wal_store::WalRecord::RecordSpentNullifiers {
                nullifiers: vec![contract_tx],
            })
            .unwrap();
        assert!(
            !ledger.finalized_txs.contains(&contract_tx),
            "DA-P3-3 keeps contract nullifiers out of finalized_txs"
        );
        assert!(ledger.is_tx_finalized(&contract_tx));

        let resp = handle_inspect_query(&ledger, EpochId(1), &contract_tx.to_hex());
        assert!(
            matches!(
                resp,
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    ref target_hex,
                    ..
                } if target_hex.eq_ignore_ascii_case(&contract_tx.to_hex())
            ),
            "InspectQuery must resolve contract spent_nullifiers as kind=2: {resp:?}"
        );
        let prefix_resp = handle_inspect_query(&ledger, EpochId(1), &contract_tx.to_hex()[..16]);
        assert!(
            matches!(
                prefix_resp,
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    ref target_hex,
                    ..
                } if target_hex.eq_ignore_ascii_case(&contract_tx.to_hex())
            ),
            "InspectQuery 16-hex prefix must resolve contract spent_nullifiers: {prefix_resp:?}"
        );

        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
