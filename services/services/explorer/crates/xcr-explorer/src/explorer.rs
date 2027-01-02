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

//! Read-Only Public Network Explorer (`xcr-explorer` / `--snapshot`).
//!
//! Dynamically discovers and polls live nodes over UDP (`GetPeers` + `GetNetworkTelemetry` /
//! `GetStatus`) with a 2-second in-memory cache so public web traffic never amplifies node load,
//! publishes aggregate **network-only** ledger state (`epoch`, `circulating_supply`,
//! `total_burned`, `finalized_tx_count`, `active_miners`, `canonical_state_root`,
//! `network_online`, `consensus_synced`) with **zero per-device or server listings**, and serves
//! `/api/inspect` `<256B` Merkle inclusion proof verification.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, is_public_ip, rpc_call};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::QrCode;
use xcr_state::{StateLeaf, verify_account_inclusion_proof};

use xcr_http_kit::jsonrpc::handle_jsonrpc_post_readonly;
use xcr_http_kit::{Incoming, Intake, json_escape, percent_decode, query_param};

/// Peer endpoint tracked by the explorer, separating explicitly configured `--seeds`
/// (`trusted_seed = true`) from untrusted LAN/DHT-discovered peers (`trusted_seed = false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerSeed {
    pub label: String,
    pub addr: SocketAddr,
    pub trusted_seed: bool,
}

impl ExplorerSeed {
    /// Explicitly configured operator `--seeds` endpoint permitted to vote on quorum state root.
    pub fn trusted(label: impl Into<String>, addr: SocketAddr) -> Self {
        Self {
            label: label.into(),
            addr,
            trusted_seed: true,
        }
    }

    /// Untrusted LAN/DHT-discovered peer (observational only; NEVER permitted to vote on quorum).
    pub fn untrusted(label: impl Into<String>, addr: SocketAddr) -> Self {
        Self {
            label: label.into(),
            addr,
            trusted_seed: false,
        }
    }
}

fn trusted_seeds_from_pairs(seeds: &[(String, SocketAddr)]) -> Vec<ExplorerSeed> {
    seeds
        .iter()
        .map(|(label, addr)| ExplorerSeed::trusted(label.clone(), *addr))
        .collect()
}

struct NodeSample {
    endpoint: SocketAddr,
    trusted_seed: bool,
    online: bool,
    epoch: u64,
    circulating_supply: Amount,
    total_burned: Amount,
    finalized_tx_count: u64,
    active_miners: u32,
    /// `None` while the node is offline. Kept as a hash, never as text a peer sent.
    state_root: Option<Hash32>,
}

/// True if `s`, a name or id a peer sent, is safe to pass on as it is: 1 to 140 letters,
/// digits and `_ @ . -`, which covers every address, transaction id and handle and cannot be
/// markup, a quote or a control character wherever the answer ends up.
fn is_plain_id(s: &str) -> bool {
    (1..=140).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@.-:".contains(&b))
}

fn probe_single_node(ep: SocketAddr, trusted_seed: bool) -> NodeSample {
    if let Ok(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        finalized_tx_count,
        state_root,
        active_miners,
        ..
    }) = rpc_call(
        ep,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(900),
    ) {
        return NodeSample {
            endpoint: ep,
            trusted_seed,
            online: true,
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            active_miners,
            state_root: Some(state_root),
        };
    }

    match rpc_call(ep, &NodeRpcRequest::GetStatus, Duration::from_millis(1_000)) {
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            ..
        }) => NodeSample {
            endpoint: ep,
            trusted_seed,
            online: true,
            epoch: epoch.0,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            active_miners: 0,
            state_root: Some(state_root),
        },
        _ => NodeSample {
            endpoint: ep,
            trusted_seed,
            online: false,
            epoch: 0,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            finalized_tx_count: 0,
            active_miners: 0,
            state_root: None,
        },
    }
}

/// Probes configured peers in parallel using each peer's explicit `trusted_seed` flag, and
/// optionally probes additional mesh peers reported by reachable trusted seeds (`trusted_seed =
/// false`, NEVER permitted to vote on canonical `state_root` or `epoch`).
fn sample_live_mesh(peers: &[ExplorerSeed]) -> Vec<NodeSample> {
    let mut known: BTreeMap<SocketAddr, bool> = BTreeMap::new();
    for peer in peers {
        known
            .entry(peer.addr)
            .and_modify(|trusted| *trusted |= peer.trusted_seed)
            .or_insert(peer.trusted_seed);
    }
    let mut samples: Vec<NodeSample> = Vec::with_capacity(known.len() + 8);

    thread::scope(|s| {
        let mut handles = Vec::with_capacity(known.len());
        for (&ep, &trusted) in &known {
            handles.push(s.spawn(move || probe_single_node(ep, trusted)));
        }
        for h in handles {
            if let Ok(p) = h.join() {
                samples.push(p);
            }
        }
    });

    // Ask up to 3 reachable trusted seeds for additional live nodes in the mesh (observational only):
    let online_introducers: Vec<SocketAddr> = samples
        .iter()
        .filter(|p| p.online && p.trusted_seed)
        .take(3)
        .map(|p| p.endpoint)
        .collect();
    let mut discovered: Vec<SocketAddr> = Vec::new();
    for intro in online_introducers {
        if let Ok(NodeRpcResponse::Peers { peers }) = rpc_call(
            intro,
            &NodeRpcRequest::GetPeers { limit: 16 },
            Duration::from_millis(500),
        ) {
            for peer in peers {
                if is_public_ip(&peer.ip()) && !known.contains_key(&peer) {
                    known.insert(peer, false);
                    discovered.push(peer);
                    if discovered.len() >= 12 {
                        break;
                    }
                }
            }
        }
        if discovered.len() >= 12 {
            break;
        }
    }

    if !discovered.is_empty() {
        thread::scope(|s| {
            let mut handles = Vec::with_capacity(discovered.len());
            for ep in discovered {
                handles.push(s.spawn(move || probe_single_node(ep, false)));
            }
            for h in handles {
                if let Ok(p) = h.join() {
                    samples.push(p);
                }
            }
        });
    }

    samples
}

/// Probes ONLY explicitly trusted seeds (`trusted_seed == true`) in parallel to establish quorum
/// canonical state. Untrusted LAN/DHT peers are skipped so they can never influence quorum.
fn sample_trusted_seeds(peers: &[ExplorerSeed]) -> Vec<NodeSample> {
    let known: BTreeSet<SocketAddr> = peers
        .iter()
        .filter(|p| p.trusted_seed)
        .map(|p| p.addr)
        .collect();
    let mut samples: Vec<NodeSample> = Vec::with_capacity(known.len());
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(known.len());
        for &ep in &known {
            handles.push(s.spawn(move || probe_single_node(ep, true)));
        }
        for h in handles {
            if let Ok(p) = h.join() {
                samples.push(p);
            }
        }
    });
    samples
}

fn canonical_quorum_from_samples(samples: &[NodeSample]) -> Option<(Hash32, usize)> {
    let trusted_online = samples
        .iter()
        .filter(|p| p.online && p.trusted_seed)
        .count();
    let root = select_canonical_sample(samples)
        .0
        .and_then(|s| s.state_root)?;
    (trusted_online > 0).then_some((root, trusted_online))
}

/// Selects the canonical ledger sample by strict majority quorum across configured trusted seeds
/// (`trusted_seed == true`). Untrusted peers discovered via `GetPeers` never vote, and a single
/// rogue seed claiming `epoch = u64::MAX` cannot override an honest majority.
///
/// Returns `(selected_sample, consensus_synced)`.
fn select_canonical_sample(samples: &[NodeSample]) -> (Option<&NodeSample>, bool) {
    let trusted_total = samples.iter().filter(|p| p.trusted_seed).count();
    let trusted_online: Vec<&NodeSample> = samples
        .iter()
        .filter(|p| p.online && p.trusted_seed)
        .collect();
    if trusted_online.is_empty() {
        return (None, false);
    }
    let quorum = (trusted_total / 2) + 1;
    let mut groups: BTreeMap<(u64, Option<[u8; 32]>), Vec<&NodeSample>> = BTreeMap::new();
    for s in &trusted_online {
        groups
            .entry((s.epoch, s.state_root.map(|r| r.0)))
            .or_default()
            .push(*s);
    }

    // 1. Prefer strict majority quorum agreement on exact `(epoch, state_root)`.
    if let Some((_, members)) = groups
        .iter()
        .filter(|(_, m)| m.len() >= quorum)
        .max_by_key(|((epoch, _), m)| (m.len(), *epoch))
    {
        let rep = members.iter().copied().max_by_key(|s| s.finalized_tx_count);
        return (rep, true);
    }

    // 2. No exact-epoch majority (e.g. nodes mid-transition between consecutive epochs):
    //    never trust a single outlier's `max_by_key(epoch)`; pick the highest-vote group
    //    breaking ties by median/lowest epoch, and mark `consensus_synced = false`.
    let max_votes = groups.values().map(Vec::len).max().unwrap_or(0);
    type QuorumGroup<'a, 'b> = ((u64, Option<[u8; 32]>), &'a [&'b NodeSample]);
    let mut top_groups: Vec<QuorumGroup<'_, '_>> = groups
        .iter()
        .filter(|(_, m)| m.len() == max_votes)
        .map(|(k, m)| (*k, m.as_slice()))
        .collect();
    top_groups.sort_by_key(|((epoch, root), _)| (*epoch, *root));
    // Lower median resists a single forged `epoch = u64::MAX` outlier when votes tie.
    let chosen_idx = (top_groups.len().saturating_sub(1)) / 2;
    let rep = top_groups
        .get(chosen_idx)
        .and_then(|(_, m)| m.iter().copied().max_by_key(|s| s.finalized_tx_count));
    (rep, false)
}

/// Builds the network-only explorer JSON snapshot (`xcr-explorer --snapshot`) for `TestnetBeta`.
pub fn explorer_snapshot_json(seeds: &[(String, SocketAddr)]) -> String {
    explorer_snapshot_json_for_network(seeds, NetworkProfile::TestnetBeta)
}

/// Builds the network-only explorer JSON snapshot for `network` (`Mainnet` or `TestnetBeta`)
/// from explicitly configured trusted seeds.
///
/// Publishes strictly aggregate network and ledger state — zero individual devices, server
/// regions, IP addresses, or machine counts.
pub fn explorer_snapshot_json_for_network(
    seeds: &[(String, SocketAddr)],
    network: NetworkProfile,
) -> String {
    let peers = trusted_seeds_from_pairs(seeds);
    explorer_snapshot_json_with_peers(&peers, network)
}

/// Builds the network-only explorer JSON snapshot for `network` using explicit [`ExplorerSeed`]
/// trust flags (only `trusted_seed == true` endpoints may establish quorum).
pub fn explorer_snapshot_json_with_peers(
    peers: &[ExplorerSeed],
    network: NetworkProfile,
) -> String {
    build_explorer_json(peers, network, None).0
}

/// Like [`explorer_snapshot_json_with_peers`], preserving `epoch_changed_unix` across runs
/// whenever `prev_snapshot_json` reports the same canonical epoch so frontends accurately detect
/// stalled epoch progression instead of falsely displaying "Healthy".
pub fn explorer_snapshot_json_with_peers_and_prev(
    peers: &[ExplorerSeed],
    network: NetworkProfile,
    prev_snapshot_json: Option<&str>,
) -> String {
    build_explorer_json(peers, network, prev_snapshot_json).0
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}":"#);
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn parse_prev_epoch_state(prev_json: &str) -> Option<(u64, u64)> {
    let prev_epoch = extract_json_u64(prev_json, "epoch")?;
    let prev_changed = extract_json_u64(prev_json, "epoch_changed_unix")
        .filter(|&ts| ts > 0)
        .or_else(|| extract_json_u64(prev_json, "generated_unix").filter(|&ts| ts > 0))?;
    Some((prev_epoch, prev_changed))
}

fn build_explorer_json(
    peers: &[ExplorerSeed],
    network: NetworkProfile,
    prev_snapshot_json: Option<&str>,
) -> (String, Option<(Hash32, usize)>) {
    let samples = sample_live_mesh(peers);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let quorum = canonical_quorum_from_samples(&samples);
    let prev_epoch_state = prev_snapshot_json.and_then(parse_prev_epoch_state);
    (
        explorer_json_from_with_prev(&samples, network, now_unix, prev_epoch_state),
        quorum,
    )
}

/// The snapshot for what the probed nodes answered.
///
/// Everything in it that comes from a peer is a number, an amount or a hash, each read into
/// its own type and written out again by this function: no text a peer sent is copied into the
/// snapshot. The scheduled job that publishes it (`.github/workflows/explorer-snapshot.yml`) checks the
/// file once more before it goes anywhere.
#[cfg(test)]
fn explorer_json_from(samples: &[NodeSample], network: NetworkProfile, now_unix: u64) -> String {
    explorer_json_from_with_prev(samples, network, now_unix, None)
}

fn explorer_json_from_with_prev(
    samples: &[NodeSample],
    network: NetworkProfile,
    now_unix: u64,
    prev_epoch_state: Option<(u64, u64)>,
) -> String {
    let countdown_secs =
        match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => seconds_remaining,
            _ => 0,
        };

    let (best, consensus_synced) = select_canonical_sample(samples);
    let network_online = best.is_some();

    let (highest_epoch, circulating_str, burned_str, tx_count, active_miners, canonical_root) =
        if let Some(top) = best {
            (
                top.epoch,
                top.circulating_supply.format_symbolic(),
                top.total_burned.format_symbolic(),
                top.finalized_tx_count,
                top.active_miners,
                top.state_root
                    .map_or_else(|| String::from("offline"), |root| root.to_string()),
            )
        } else {
            (
                0,
                Amount::ZERO.format_symbolic(),
                Amount::ZERO.format_symbolic(),
                0,
                0,
                String::from("offline"),
            )
        };

    let epoch_changed_unix = if !network_online {
        0
    } else if let Some((prev_epoch, prev_changed)) = prev_epoch_state
        && prev_epoch == highest_epoch
        && prev_changed <= now_unix
    {
        prev_changed
    } else {
        now_unix
    };

    format!(
        r#"{{"generated_unix":{},"network":"{}","mainnet_genesis_utc":"{}","seconds_to_mainnet_genesis":{},"network_online":{},"consensus_synced":{},"epoch":{},"epoch_changed_unix":{},"circulating_supply":"{}","total_burned":"{}","finalized_tx_count":{},"finalized_tx_count_str":"{}","active_miners":{},"canonical_state_root":"{}"}}"#,
        now_unix,
        network.chain_id(),
        MAINNET_GENESIS_ISO8601,
        countdown_secs,
        network_online,
        consensus_synced,
        highest_epoch,
        epoch_changed_unix,
        circulating_str,
        burned_str,
        tx_count,
        tx_count,
        active_miners,
        json_escape(&canonical_root),
    )
}

fn verify_inspect_reply_against_canonical(
    leaf: &StateLeaf,
    authenticated_root: Hash32,
    inclusion_proof_bytes: &[u8],
    canonical_state_root: Option<Hash32>,
) -> bool {
    let Some(canonical) = canonical_state_root else {
        return false;
    };
    if authenticated_root != canonical {
        return false;
    }
    verify_account_inclusion_proof(inclusion_proof_bytes, leaf, &canonical)
}

fn query_peers_inspect(
    peers: &[ExplorerSeed],
    query: &str,
    timeout: Duration,
) -> Vec<(SocketAddr, bool, NodeRpcResponse)> {
    let mut unique: BTreeMap<SocketAddr, bool> = BTreeMap::new();
    for peer in peers {
        unique
            .entry(peer.addr)
            .and_modify(|trusted| *trusted |= peer.trusted_seed)
            .or_insert(peer.trusted_seed);
    }
    let mut replies = Vec::new();
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(unique.len());
        for (ep, trusted) in unique {
            let qs = query.to_owned();
            handles.push(s.spawn(move || {
                rpc_call(ep, &NodeRpcRequest::InspectQuery { query: qs }, timeout)
                    .ok()
                    .map(|resp| (ep, trusted, resp))
            }));
        }
        for h in handles {
            if let Ok(Some(item)) = h.join() {
                replies.push(item);
            }
        }
    });
    replies
}

fn build_inspect_json(
    peers: &[ExplorerSeed],
    raw_q: &str,
    cached_quorum: Option<(Hash32, usize)>,
) -> String {
    let q = raw_q.trim();
    if q.len() < 6 || q.len() > 140 || !is_plain_id(q) {
        return r#"{"found":false,"error":"enter at least 6 hex chars (`address:…` or `tx_id`)"}"#
            .to_owned();
    }

    let quorum = cached_quorum.or_else(|| {
        let samples = sample_trusted_seeds(peers);
        canonical_quorum_from_samples(&samples)
    });
    let canonical_root = quorum.map(|(root, _)| root);
    let trusted_quorum_threshold = quorum.map_or(usize::MAX, |(_, online)| (online / 2) + 1);

    let replies = query_peers_inspect(peers, q, Duration::from_millis(1_100));

    // Count distinct trusted-seed votes for transaction (`kind == 2`) hits matching `canonical_root`
    // so a single rogue/untrusted peer can never forge `root_verified: true`.
    let mut trusted_tx_votes: BTreeMap<String, usize> = BTreeMap::new();
    for (_, trusted, resp) in &replies {
        if *trusted
            && let NodeRpcResponse::InspectResult {
                kind: 2,
                target_hex,
                authenticated_root,
                ..
            } = resp
            && is_plain_id(target_hex)
            && canonical_root == Some(*authenticated_root)
        {
            *trusted_tx_votes.entry(target_hex.clone()).or_insert(0) += 1;
        }
    }

    // Prefer a verified hit matching the trusted-seed quorum `canonical_root`.
    let mut best_hit: Option<NodeRpcResponse> = None;
    let mut best_verified = false;
    for (_, _, resp) in replies {
        if let NodeRpcResponse::InspectResult {
            kind,
            ref target_hex,
            address,
            balance,
            nonce,
            daily_limit,
            daily_spent,
            current_day,
            key_record_commitment,
            public_key,
            last_touched_epoch,
            authenticated_root,
            ref inclusion_proof_bytes,
            ..
        } = resp
            && kind != 0
            && is_plain_id(target_hex)
        {
            let verified = if kind == 1 {
                verify_inspect_reply_against_canonical(
                    &StateLeaf {
                        address,
                        balance,
                        nonce,
                        daily_limit,
                        daily_spent,
                        current_day,
                        key_record_commitment,
                        public_key,
                        last_touched_epoch,
                    },
                    authenticated_root,
                    inclusion_proof_bytes,
                    canonical_root,
                )
            } else {
                canonical_root == Some(authenticated_root)
                    && trusted_tx_votes.get(target_hex).copied().unwrap_or(0)
                        >= trusted_quorum_threshold
            };
            if verified {
                best_hit = Some(resp);
                best_verified = true;
                break;
            }
            if best_hit.is_none() || (!best_verified && canonical_root == Some(authenticated_root))
            {
                best_hit = Some(resp);
            }
        }
    }

    let Some(NodeRpcResponse::InspectResult {
        kind,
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
    }) = best_hit
    else {
        return r#"{"found":false,"error":"not found in active Pocket ledger or finalized tx set"}"#
            .to_owned();
    };
    // The one piece of free text in a node's answer.
    if !is_plain_id(&target_hex) {
        return r#"{"found":false,"error":"the node's answer was not a plain address or id"}"#
            .to_owned();
    }

    if kind == 1 {
        let merkle_verified = verify_inspect_reply_against_canonical(
            &StateLeaf {
                address,
                balance,
                nonce,
                daily_limit,
                daily_spent,
                current_day,
                key_record_commitment,
                public_key,
                last_touched_epoch,
            },
            authenticated_root,
            &inclusion_proof_bytes,
            canonical_root,
        );
        format!(
            r#"{{"found":true,"type":"account","target":"{}","balance":"{}","nonce":{},"nonce_str":"{}","epoch":{},"merkle_verified":{},"proof_bytes":{},"authenticated_root":"{}"}}"#,
            json_escape(&target_hex),
            balance.format_symbolic(),
            nonce,
            nonce,
            epoch.0,
            merkle_verified,
            inclusion_proof_bytes.len(),
            authenticated_root,
        )
    } else {
        let root_verified = best_verified;
        format!(
            r#"{{"found":true,"type":"transaction","target":"{}","epoch":{},"root_verified":{},"state_root":"{}"}}"#,
            json_escape(&target_hex),
            epoch.0,
            root_verified,
            authenticated_root,
        )
    }
}

/// Verifies `/api/checkout-status` strictly against the trusted-seed quorum `canonical_root`:
/// - rejects malformed or oversized (`> 140` byte) queries before emitting any UDP RPC;
/// - requires Merkle inclusion verification via [`verify_inspect_reply_against_canonical`] for
///   account balance hits (`kind == 1`);
/// - requires strict majority confirmation across online trusted seeds for finalized transaction
///   hits (`kind == 2`), never trusting a single unverified peer response for `{"paid":true}`.
fn build_checkout_status_response(
    peers: &[ExplorerSeed],
    raw_q: &str,
    min_amt: Amount,
    cached_quorum: Option<(Hash32, usize)>,
) -> (&'static str, String) {
    let q = raw_q.trim();
    if q.len() < 6 || q.len() > 140 || !is_plain_id(q) {
        return (
            "400 Bad Request",
            r#"{"paid":false,"error":"invalid address or transaction id"}"#.to_owned(),
        );
    }

    let Some((canonical_root, trusted_online)) = cached_quorum.or_else(|| {
        let samples = sample_trusted_seeds(peers);
        canonical_quorum_from_samples(&samples)
    }) else {
        return ("200 OK", r#"{"paid":false}"#.to_owned());
    };
    let quorum = (trusted_online / 2) + 1;

    let replies = query_peers_inspect(peers, q, Duration::from_millis(800));
    let mut tx_confirmations: BTreeMap<String, (usize, Amount)> = BTreeMap::new();

    for (_, trusted, resp) in replies {
        let NodeRpcResponse::InspectResult {
            kind,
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
            authenticated_root,
            inclusion_proof_bytes,
            ..
        } = resp
        else {
            continue;
        };
        if kind == 0 || !is_plain_id(&target_hex) {
            continue;
        }
        if kind == 1 {
            if balance >= min_amt
                && verify_inspect_reply_against_canonical(
                    &StateLeaf {
                        address,
                        balance,
                        nonce,
                        daily_limit,
                        daily_spent,
                        current_day,
                        key_record_commitment,
                        public_key,
                        last_touched_epoch,
                    },
                    authenticated_root,
                    &inclusion_proof_bytes,
                    Some(canonical_root),
                )
            {
                return (
                    "200 OK",
                    format!(
                        r#"{{"paid":true,"target":"{}","balance":"{}"}}"#,
                        json_escape(&target_hex),
                        balance.format_symbolic()
                    ),
                );
            }
        } else if kind == 2 && trusted && authenticated_root == canonical_root {
            let entry = tx_confirmations
                .entry(target_hex.clone())
                .or_insert((0, balance));
            entry.0 += 1;
            if entry.0 >= quorum {
                return (
                    "200 OK",
                    format!(
                        r#"{{"paid":true,"target":"{}","balance":"{}"}}"#,
                        json_escape(&target_hex),
                        balance.format_symbolic()
                    ),
                );
            }
        }
    }

    ("200 OK", r#"{"paid":false}"#.to_owned())
}

/// Discovers live Testnet peers via LAN broadcast + BitTorrent Mainline DHT (untrusted discovery).
pub fn default_explorer_seeds() -> Vec<(String, SocketAddr)> {
    explorer_seeds_for_network(NetworkProfile::TestnetBeta)
}

/// Discovers live peers for `network` via LAN broadcast + BitTorrent Mainline DHT (zero hardcoded
/// seeds). Callers passing these into [`serve_explorer_with_peers`] should prefer
/// [`explorer_discovered_peers_for_network`] so discovered peers stay marked `trusted_seed = false`.
pub fn explorer_seeds_for_network(network: NetworkProfile) -> Vec<(String, SocketAddr)> {
    xcr_p2p::resolve_network_bootstrap_peers(network, Duration::from_millis(2_500))
        .into_iter()
        .enumerate()
        .map(|(i, addr)| (format!("Peer {}", i + 1), addr))
        .collect()
}

/// Discovers live peers for `network` via LAN broadcast + BitTorrent Mainline DHT, marking every
/// discovered peer `trusted_seed = false` so untrusted DHT peers cannot spoof explorer quorum.
pub fn explorer_discovered_peers_for_network(network: NetworkProfile) -> Vec<ExplorerSeed> {
    explorer_seeds_for_network(network)
        .into_iter()
        .map(|(label, addr)| ExplorerSeed::untrusted(label, addr))
        .collect()
}

/// Runs the public read-only HTTP Testnet Explorer on `listener` using explicit trusted seeds.
pub fn serve_explorer(listener: TcpListener, seeds: Vec<(String, SocketAddr)>) -> io::Result<()> {
    serve_explorer_for_network(listener, seeds, NetworkProfile::TestnetBeta)
}

/// Runs the public read-only HTTP Explorer on `listener` for `network` using explicit trusted seeds.
pub fn serve_explorer_for_network(
    listener: TcpListener,
    seeds: Vec<(String, SocketAddr)>,
    network: NetworkProfile,
) -> io::Result<()> {
    let peers = trusted_seeds_from_pairs(&seeds);
    serve_explorer_with_peers(listener, peers, network)
}

/// Maximum age (seconds) before a cached explorer snapshot is considered critically stale on
/// `GET /healthz` (`300s` = 5 epochs).
const HEALTHZ_STALE_AFTER_SECS: u64 = 300;

struct CachedExplorerSnapshot {
    fetched_at: Instant,
    json: String,
    quorum: Option<(Hash32, usize)>,
}

fn build_healthz_response(
    cached_snapshot: Option<&CachedExplorerSnapshot>,
    peers_configured: usize,
) -> (&'static str, String) {
    match cached_snapshot {
        None => (
            "503 Service Unavailable",
            format!(
                r#"{{"ok":false,"snapshot_age_secs":null,"stale":true,"peers_configured":{peers_configured}}}"#
            ),
        ),
        Some(snap) => {
            let age_secs = snap.fetched_at.elapsed().as_secs();
            let stale = age_secs > HEALTHZ_STALE_AFTER_SECS;
            let ok = !stale;
            let status = if ok {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            (
                status,
                format!(
                    r#"{{"ok":{ok},"snapshot_age_secs":{age_secs},"stale":{stale},"peers_configured":{peers_configured}}}"#
                ),
            )
        }
    }
}

/// Extracts a quoted JSON string field `"key":"value"` from a small flat JSON body without
/// third-party dependencies (strictly bounded for stateless wallet gateway requests).
fn extract_json_hex_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(r#""{key}""#);
    let idx = body.find(&needle)?;
    let rest = body[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Decodes lowercase/uppercase hex with a hard byte ceiling.
fn decode_hex_capped(hex: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let clean = hex.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) || clean.len() / 2 > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = match bytes[i] {
            b'0'..=b'9' => bytes[i] - b'0',
            b'a'..=b'f' => bytes[i] - b'a' + 10,
            b'A'..=b'F' => bytes[i] - b'A' + 10,
            _ => return None,
        };
        let lo = match bytes[i + 1] {
            b'0'..=b'9' => bytes[i + 1] - b'0',
            b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i + 1] - b'A' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

/// Stateless non-custodial wallet account lookup (`GET /api/wallet/account?address=...`).
/// Verifies Merkle inclusion against the trusted-seed canonical root when available.
fn build_wallet_account_response(
    peers: &[ExplorerSeed],
    raw_addr: &str,
    cached_quorum: Option<(Hash32, usize)>,
) -> (&'static str, String) {
    let q = raw_addr.trim();
    if q.len() < 6 || q.len() > 140 || !is_plain_id(q) {
        return (
            "400 Bad Request",
            r#"{"found":false,"error":"invalid address parameter"}"#.to_owned(),
        );
    }
    let canonical_root = cached_quorum
        .or_else(|| {
            let samples = sample_trusted_seeds(peers);
            canonical_quorum_from_samples(&samples)
        })
        .map(|(root, _)| root);

    let replies = query_peers_inspect(peers, q, Duration::from_millis(800));
    for (_, _, resp) in replies {
        let NodeRpcResponse::InspectResult {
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
        } = resp
        else {
            continue;
        };
        if !is_plain_id(&target_hex) {
            continue;
        }
        let merkle_verified = verify_inspect_reply_against_canonical(
            &StateLeaf {
                address,
                balance,
                nonce,
                daily_limit,
                daily_spent,
                current_day,
                key_record_commitment,
                public_key,
                last_touched_epoch,
            },
            authenticated_root,
            &inclusion_proof_bytes,
            canonical_root,
        );
        return (
            "200 OK",
            format!(
                r#"{{"found":true,"address":"{}","balance_bits":"{}","balance":"{}","nonce":{},"daily_limit_bits":"{}","epoch":{},"merkle_verified":{},"state_root":"{}"}}"#,
                json_escape(&target_hex),
                balance.bits(),
                balance.format_symbolic(),
                nonce,
                daily_limit.bits(),
                epoch.0,
                merkle_verified,
                authenticated_root,
            ),
        );
    }
    let state_root_hex = canonical_root.map_or_else(String::new, |r| r.to_string());
    (
        "200 OK",
        format!(
            r#"{{"found":false,"address":"{}","balance_bits":"0","balance":"0.000000000000 XCR","nonce":0,"epoch":0,"merkle_verified":false,"state_root":"{}"}}"#,
            json_escape(q),
            state_root_hex,
        ),
    )
}

/// Stateless `@handle.xcr` resolution (`GET /api/wallet/handle?name=@alice.xcr`).
fn build_wallet_handle_response(peers: &[ExplorerSeed], raw_name: &str) -> (&'static str, String) {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || !is_plain_id(trimmed) {
        return (
            "400 Bad Request",
            r#"{"found":false,"error":"invalid handle parameter"}"#.to_owned(),
        );
    }
    let req = NodeRpcRequest::ResolveHandle {
        name: trimmed.to_owned(),
    };
    for peer in peers.iter().take(4) {
        if let Ok(NodeRpcResponse::HandleResolution {
            found,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        }) = rpc_call(peer.addr, &req, Duration::from_millis(800))
        {
            if found {
                let payable = xcr_sdk::format_payable_address(&owner);
                return (
                    "200 OK",
                    format!(
                        r#"{{"found":true,"handle":"{}","address":"{}","stealth_uri":"{}","owner_since_epoch":{}}}"#,
                        json_escape(&normalized_name),
                        json_escape(&payable),
                        json_escape(&stealth_uri),
                        owner_since_epoch,
                    ),
                );
            }
            return (
                "200 OK",
                format!(
                    r#"{{"found":false,"handle":"{}"}}"#,
                    json_escape(trimmed)
                ),
            );
        }
    }
    (
        "503 Service Unavailable",
        r#"{"found":false,"error":"no reachable peers for handle resolution"}"#.to_owned(),
    )
}

/// Stateless submission relay for pre-signed browser WASM wallet transactions
/// (`POST /api/wallet/submit`). Strictly allowlists ONLY client-signed transaction variants
/// (`SubmitBulletproofFastPay`, `AnnounceStealthOutputV2`, `ClaimStealthUtxo`, `PqPoolTransact`)
/// and NEVER holds or sees any private key.
fn build_wallet_submit_response(peers: &[ExplorerSeed], http_body: &str) -> (&'static str, String) {
    const MAX_WALLET_SUBMIT_BYTES: usize = 32_768;
    let Some(hex) = extract_json_hex_field(http_body, "rpc_request_hex") else {
        return (
            "400 Bad Request",
            r#"{"accepted":false,"error":"missing rpc_request_hex field"}"#.to_owned(),
        );
    };
    let Some(wire) = decode_hex_capped(hex, MAX_WALLET_SUBMIT_BYTES) else {
        return (
            "400 Bad Request",
            r#"{"accepted":false,"error":"invalid or oversized rpc_request_hex"}"#.to_owned(),
        );
    };
    let Some(req) = NodeRpcRequest::decode(&wire) else {
        return (
            "400 Bad Request",
            r#"{"accepted":false,"error":"malformed NodeRpcRequest wire payload"}"#.to_owned(),
        );
    };
    let allowed = matches!(
        req,
        NodeRpcRequest::SubmitBulletproofFastPay { .. }
            | NodeRpcRequest::AnnounceStealthOutputV2 { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::PqPoolTransact { .. }
    );
    if !allowed {
        return (
            "403 Forbidden",
            r#"{"accepted":false,"error":"RPC request variant not permitted on public wallet submit gateway"}"#
                .to_owned(),
        );
    }

    let mut last_err: Option<String> = None;
    for peer in peers.iter().take(4) {
        match rpc_call(peer.addr, &req, Duration::from_millis(2_000)) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                new_state_root,
                message,
                ..
            }) => {
                return (
                    "200 OK",
                    format!(
                        r#"{{"accepted":{accepted},"tx_id":"{tx_id}","latency_ms":{finality_latency_ms},"state_root":"{new_state_root}","message":"{}"}}"#,
                        json_escape(&message),
                    ),
                );
            }
            Ok(NodeRpcResponse::AckStealthAnnounce) => {
                return (
                    "200 OK",
                    r#"{"accepted":true,"message":"stealth output announced"}"#.to_owned(),
                );
            }
            Ok(NodeRpcResponse::StealthClaimReceipt {
                accepted,
                new_state_root,
                message,
                ..
            }) => {
                return (
                    "200 OK",
                    format!(
                        r#"{{"accepted":{accepted},"state_root":"{new_state_root}","message":"{}"}}"#,
                        json_escape(&message),
                    ),
                );
            }
            Ok(NodeRpcResponse::Error(msg)) => {
                last_err = Some(msg);
            }
            Ok(_) => {
                return (
                    "200 OK",
                    r#"{"accepted":true,"message":"submitted to peer"}"#.to_owned(),
                );
            }
            Err(e) => {
                last_err = Some(e.to_string());
            }
        }
    }
    let msg = last_err.unwrap_or_else(|| "no reachable peers".to_owned());
    (
        "502 Bad Gateway",
        format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(&msg)),
    )
}

/// Runs the public read-only HTTP Explorer on `listener` for `network` with explicit per-peer
/// `trusted_seed` flags (only `--seeds` endpoints are trusted for quorum verification).
pub fn serve_explorer_with_peers(
    listener: TcpListener,
    peers: Vec<ExplorerSeed>,
    network: NetworkProfile,
) -> io::Result<()> {
    let mut cached_snapshot: Option<CachedExplorerSnapshot> = None;

    let intake = Intake::start(listener, 65_536)?;
    loop {
        let Incoming {
            request: req,
            mut conn,
            ..
        } = intake.next();
        let first_line = req.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let raw_target = parts.next().unwrap_or("/");
        let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

        let (status, content_type, body): (&str, &str, Cow<'static, str>) = match (method, path) {
            ("GET", "/") | ("GET", "/index.html") => (
                "200 OK",
                "text/html; charset=utf-8",
                Cow::Borrowed(EXPLORER_HTML),
            ),
            ("GET", "/explorer.css") => (
                "200 OK",
                "text/css; charset=utf-8",
                Cow::Borrowed(EXPLORER_CSS),
            ),
            ("GET", "/explorer.js") => (
                "200 OK",
                "application/javascript; charset=utf-8",
                Cow::Borrowed(EXPLORER_JS),
            ),
            ("GET", "/api/explorer") => {
                let fresh = if let Some(ref snap) = cached_snapshot
                    && snap.fetched_at.elapsed() < Duration::from_millis(1_000)
                {
                    snap.json.clone()
                } else {
                    let prev_json = cached_snapshot.as_ref().map(|s| s.json.as_str());
                    let (built, quorum) = build_explorer_json(&peers, network, prev_json);
                    cached_snapshot = Some(CachedExplorerSnapshot {
                        fetched_at: Instant::now(),
                        json: built.clone(),
                        quorum,
                    });
                    built
                };
                conn.respond(
                    "200 OK",
                    "application/json; charset=utf-8",
                    EXPLORER_API_CACHE_HEADERS,
                    fresh.as_bytes(),
                );
                continue;
            }
            ("GET", "/api/inspect") => {
                let q = query_param(query, "q")
                    .map(percent_decode)
                    .unwrap_or_default();
                let cached_quorum = cached_snapshot
                    .as_ref()
                    .filter(|s| s.fetched_at.elapsed() < Duration::from_millis(1_000))
                    .and_then(|s| s.quorum);
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(build_inspect_json(&peers, &q, cached_quorum)),
                )
            }
            ("GET", "/api/qr.svg") => {
                let data = query_param(query, "data")
                    .map(percent_decode)
                    .unwrap_or_else(|| "xcr:explorer".to_owned());
                match QrCode::encode_str(&data) {
                    Ok(qr) => (
                        "200 OK",
                        "image/svg+xml; charset=utf-8",
                        Cow::Owned(qr.to_svg(4)),
                    ),
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        Cow::Owned(format!(r#"{{"error":"{}"}}"#, json_escape(&e.to_string()))),
                    ),
                }
            }
            ("GET", "/api/checkout-status") => {
                let addr_str = query_param(query, "address")
                    .or_else(|| query_param(query, "inv"))
                    .map(percent_decode)
                    .unwrap_or_default();
                let min_amt_res = match query_param(query, "min_chips") {
                    Some(v) => v.parse::<u128>().ok().and_then(Amount::from_chips),
                    None => Amount::from_chips(1),
                };
                let Some(min_amt) = min_amt_res else {
                    conn.respond(
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        EXPLORER_SECURITY_HEADERS,
                        br#"{"paid":false,"error":"invalid or out-of-range min_chips"}"#,
                    );
                    continue;
                };
                let cached_quorum = cached_snapshot
                    .as_ref()
                    .filter(|s| s.fetched_at.elapsed() < Duration::from_millis(1_000))
                    .and_then(|s| s.quorum);
                let (st, paid_json) =
                    build_checkout_status_response(&peers, &addr_str, min_amt, cached_quorum);
                (st, "application/json; charset=utf-8", Cow::Owned(paid_json))
            }
            ("GET", "/api/wallet/account") => {
                let addr_q = query_param(query, "address")
                    .map(percent_decode)
                    .unwrap_or_default();
                let cached_quorum = cached_snapshot
                    .as_ref()
                    .filter(|s| s.fetched_at.elapsed() < Duration::from_millis(1_000))
                    .and_then(|s| s.quorum);
                let (st, json) = build_wallet_account_response(&peers, &addr_q, cached_quorum);
                (st, "application/json; charset=utf-8", Cow::Owned(json))
            }
            ("GET", "/api/wallet/handle") => {
                let name_q = query_param(query, "name")
                    .map(percent_decode)
                    .unwrap_or_default();
                let (st, json) = build_wallet_handle_response(&peers, &name_q);
                (st, "application/json; charset=utf-8", Cow::Owned(json))
            }
            ("POST", "/api/wallet/submit") => {
                let http_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let (st, json) = build_wallet_submit_response(&peers, http_body);
                (st, "application/json; charset=utf-8", Cow::Owned(json))
            }
            ("OPTIONS", "/rpc")
            | ("OPTIONS", "/api/explorer")
            | ("OPTIONS", "/api/inspect")
            | ("OPTIONS", "/api/checkout-status")
            | ("OPTIONS", "/api/wallet/account")
            | ("OPTIONS", "/api/wallet/handle")
            | ("OPTIONS", "/api/wallet/submit") => {
                ("200 OK", "application/json", Cow::Borrowed(""))
            }
            ("POST", "/rpc") => {
                let http_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let primary_ep = peers
                    .iter()
                    .find(|p| p.trusted_seed)
                    .or_else(|| peers.first())
                    .map(|p| p.addr)
                    .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9501)));
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    Cow::Owned(handle_jsonrpc_post_readonly(http_body, primary_ep)),
                )
            }
            ("GET", "/healthz") => {
                let (st, json) = build_healthz_response(cached_snapshot.as_ref(), peers.len());
                (st, "application/json", Cow::Owned(json))
            }
            _ => (
                "404 Not Found",
                "application/json",
                Cow::Borrowed(r#"{"error":"read-only explorer endpoint"}"#),
            ),
        };

        conn.respond(
            status,
            content_type,
            EXPLORER_SECURITY_HEADERS,
            body.as_bytes(),
        );
    }
}

const EXPLORER_SECURITY_HEADERS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nReferrer-Policy: no-referrer\r\n";

const EXPLORER_API_CACHE_HEADERS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nCache-Control: public, max-age=1, s-maxage=1\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n";

const EXPLORER_CSS: &str = include_str!("../web/explorer.css");
const EXPLORER_JS: &str = include_str!("../web/explorer.js");

const EXPLORER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Credits (∀ / XCR) — Public Network Explorer</title>
<link rel="stylesheet" href="/explorer.css">
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>∀ Credits (XCR) — Public Network Explorer</h1>
      <p>Sub-Second Finality · Private by Default · Zero Premine (∀ 0.000000000000 XCR at Epoch 0)</p>
    </div>
    <div id="health-pill" class="pill"><span class="dot"></span><span id="health-text">Checking network…</span></div>
  </header>

  <div class="search-bar">
    <input id="qInput" class="mono" placeholder="Verify any Pocket (`address:…`) or Transaction ID (`<256B` Merkle Inclusion Proof)..." />
    <button id="inspectBtn" type="button">Verify Proof</button>
  </div>
  <div id="inspectBox" class="section hidden"></div>

  <div class="grid">
    <div class="card">
      <div class="label">Current Epoch</div>
      <div class="value" id="m-epoch">—</div>
      <div class="sub">60-second settlement cadence</div>
    </div>
    <div class="card">
      <div class="label">Circulating Supply</div>
      <div class="value" id="m-supply">—</div>
      <div class="sub">100% earned from Epoch 0</div>
    </div>
    <div class="card">
      <div class="label">Total Fees Burned (15%)</div>
      <div class="value" id="m-burned">—</div>
      <div class="sub">70% Nodes · 15% Endurance · 15% Burned</div>
    </div>
    <div class="card">
      <div class="label">Finalized Transactions</div>
      <div class="value" id="m-txs">—</div>
      <div class="sub">Private amounts &amp; one-time addresses</div>
    </div>
  </div>

  <div class="section">
    <h2>
      <span>Canonical 256-Bit Ledger State Root</span>
      <span class="mono meta-text" id="m-genesis">Mainnet Gate: 2027-01-01T00:00:00Z</span>
    </h2>
    <p class="mono accent" id="m-root">—</p>
  </div>

  <div class="section">
    <h2>Run a Node</h2>
    <p id="run-node-desc" class="desc-text">Join this network as a sovereign node in one command:</p>
    <pre id="run-node-cmd" class="mono">xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node</pre>
  </div>
</div>

<script src="/explorer.js" defer></script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_http_kit::http_request;

    #[test]
    fn wallet_submit_gateway_enforces_strict_allowlist_and_input_validation() {
        let shutdown_hex: String = NodeRpcRequest::ShutdownDaemon
            .encode()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (st_forbid, body_forbid) = build_wallet_submit_response(
            &[],
            &format!(r#"{{"rpc_request_hex":"{shutdown_hex}"}}"#),
        );
        assert_eq!(st_forbid, "403 Forbidden");
        assert!(body_forbid.contains("not permitted"));

        let (st_bad_addr, _) = build_wallet_account_response(&[], "bad", None);
        assert_eq!(st_bad_addr, "400 Bad Request");

        let (st_bad_handle, _) = build_wallet_handle_response(&[], "bad handle with spaces");
        assert_eq!(st_bad_handle, "400 Bad Request");

        // Handle resolution must return a checksummed payable address accepted by `parse_payable_address`.
        let owner = xcr_primitives::Address::from_bytes([0x42; 32]);
        let (handle_peer, handle_stop) = spawn_mock_rpc_peer(move |req| match req {
            NodeRpcRequest::ResolveHandle { .. } => Some(NodeRpcResponse::HandleResolution {
                found: true,
                normalized_name: "@alice.xcr".to_owned(),
                owner,
                stealth_uri: "address/private:deadbeef".to_owned(),
                owner_since_epoch: 12,
            }),
            _ => None,
        });
        let (st_handle, body_handle) =
            build_wallet_handle_response(&[ExplorerSeed::trusted("HandleSeed", handle_peer)], "@alice.xcr");
        handle_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(st_handle, "200 OK", "{body_handle}");
        let resolved = extract_json_hex_field(&body_handle, "address").unwrap();
        assert_eq!(
            xcr_sdk::parse_payable_address(resolved),
            Some(owner),
            "handle response must emit checksummed payable address: {body_handle}"
        );
    }

    #[test]
    fn explorer_serves_network_only_dashboard_and_omits_device_lists() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seeds = vec![(
            "LocalUnreachable".to_owned(),
            "127.0.0.1:9".parse().unwrap(),
        )];
        thread::spawn(move || {
            let _ = serve_explorer(listener, seeds);
        });

        // Before any snapshot has been fetched, GET /healthz reports 503 with stale:true.
        let (hz_pre_code, hz_pre_body) = http_request(addr, "GET", "/healthz").unwrap();
        assert_eq!(hz_pre_code, 503, "{hz_pre_body}");
        assert!(hz_pre_body.contains(r#""ok":false"#), "{hz_pre_body}");
        assert!(
            hz_pre_body.contains(r#""snapshot_age_secs":null"#),
            "{hz_pre_body}"
        );
        assert!(hz_pre_body.contains(r#""stale":true"#), "{hz_pre_body}");
        assert!(
            hz_pre_body.contains(r#""peers_configured":1"#),
            "{hz_pre_body}"
        );

        let (code_html, html_hdrs, html) =
            xcr_http_kit::http_exchange(addr, "GET", "/", "", b"").unwrap();
        assert_eq!(code_html, 200);
        let html_hdrs_lc = html_hdrs.to_ascii_lowercase();
        assert!(
            html_hdrs_lc.contains("content-security-policy:"),
            "{html_hdrs}"
        );
        assert!(html_hdrs_lc.contains("default-src 'self'"), "{html_hdrs}");
        assert!(html_hdrs_lc.contains("script-src 'self'"), "{html_hdrs}");
        assert!(html_hdrs_lc.contains("style-src 'self'"), "{html_hdrs}");
        assert!(
            !html_hdrs_lc.contains("'unsafe-inline'"),
            "explorer CSP must not contain 'unsafe-inline': {html_hdrs}"
        );
        assert!(html.contains("Public Network Explorer"));
        assert!(html.contains(r#"<script src="/explorer.js" defer></script>"#));
        assert!(html.contains(r#"<link rel="stylesheet" href="/explorer.css">"#));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<style>"));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onkeydown="));
        assert!(!html.contains("style=\""));
        assert!(!html.contains("Active Mesh Computers"));

        // External /explorer.js and /explorer.css serve cleanly under the strict CSP.
        let (code_exp_js, exp_js_hdrs, exp_js) =
            xcr_http_kit::http_exchange(addr, "GET", "/explorer.js", "", b"").unwrap();
        assert_eq!(code_exp_js, 200);
        assert!(
            exp_js_hdrs
                .to_ascii_lowercase()
                .contains("application/javascript"),
            "{exp_js_hdrs}"
        );
        assert!(exp_js.contains("function escapeHtml("));
        assert!(exp_js.contains("addEventListener('click'"));
        assert!(!exp_js.contains("${r.error}"));

        let (code_exp_css, exp_css_hdrs, exp_css) =
            xcr_http_kit::http_exchange(addr, "GET", "/explorer.css", "", b"").unwrap();
        assert_eq!(code_exp_css, 200);
        assert!(
            exp_css_hdrs.to_ascii_lowercase().contains("text/css"),
            "{exp_css_hdrs}"
        );
        assert!(exp_css.contains(".search-bar"));

        let (code_api, json) = http_request(addr, "GET", "/api/explorer").unwrap();
        assert_eq!(code_api, 200);
        assert!(json.contains(r#""network":"xcr-testnet-beta-2027""#));
        assert!(json.contains(&format!(
            r#""mainnet_genesis_utc":"{MAINNET_GENESIS_ISO8601}""#
        )));
        assert!(json.contains(r#""network_online":false"#));
        assert!(json.contains(r#""active_miners":0"#), "{json}");
        assert!(!json.contains(r#""validators""#));
        assert!(!json.contains(r#""nodes_online_now""#));
        assert!(!json.contains("127.0.0.1"), "{json}");

        // Once /api/explorer has populated a fresh snapshot, GET /healthz returns 200 OK.
        let (hz_post_code, hz_post_body) = http_request(addr, "GET", "/healthz").unwrap();
        assert_eq!(hz_post_code, 200, "{hz_post_body}");
        assert!(hz_post_body.contains(r#""ok":true"#), "{hz_post_body}");
        assert!(hz_post_body.contains(r#""stale":false"#), "{hz_post_body}");
        assert!(
            hz_post_body.contains(r#""peers_configured":1"#),
            "{hz_post_body}"
        );

        // Dead checkout embed and hardcoded @treasury.xcr pay-button routes are removed (C-3).
        let (code_btn, _) = http_request(addr, "GET", "/api/pay-button?amount=500").unwrap();
        assert_eq!(code_btn, 404);
        let (code_js, _) = http_request(addr, "GET", "/embed/xcr-checkout.js").unwrap();
        assert_eq!(code_js, 404);

        // Overflowing min_chips returns 400 Bad Request instead of Amount::ZERO (C-3).
        let (code_ovf, body_ovf) = http_request(
            addr,
            "GET",
            "/api/checkout-status?address=abcdef123456&min_chips=340282366920938463463374607431768211455",
        )
        .unwrap();
        assert_eq!(code_ovf, 400, "{body_ovf}");

        // Public POST /rpc blocks xcr_sendRawTransaction in read-only mode (H-8).
        let (rpc_code, rpc_hdrs, rpc_body) = xcr_http_kit::http_exchange(
            addr,
            "POST",
            "/rpc",
            "Content-Type: application/json\r\n",
            br#"{"jsonrpc":"2.0","id":1,"method":"xcr_sendRawTransaction","params":{"raw_tx_hex":"00"}}"#,
        )
        .unwrap();
        assert_eq!(rpc_code, 200, "{rpc_body}");
        assert!(rpc_body.contains("disabled on read-only"), "{rpc_body}");
        let hdrs_lower = rpc_hdrs.to_ascii_lowercase();
        assert!(
            hdrs_lower.contains("x-content-type-options: nosniff"),
            "{rpc_hdrs}"
        );
        assert!(hdrs_lower.contains("x-frame-options: deny"), "{rpc_hdrs}");
        assert!(
            hdrs_lower.contains("content-security-policy:"),
            "{rpc_hdrs}"
        );
    }

    #[test]
    fn explorer_mainnet_mode_uses_mainnet_seeds_and_chain_id() {
        let snap = explorer_snapshot_json_for_network(
            &[("Local".into(), "127.0.0.1:9".parse().unwrap())],
            NetworkProfile::Mainnet,
        );
        assert!(snap.contains(r#""network":"xcr-mainnet-2027""#), "{snap}");
        assert!(!snap.contains(r#""validators""#), "{snap}");
    }

    #[test]
    fn the_snapshot_holds_only_numbers_amounts_and_hashes() {
        let sample = |online, epoch, active_miners, root: Option<[u8; 32]>| NodeSample {
            endpoint: "203.0.113.7:9501".parse().unwrap(),
            trusted_seed: true,
            online,
            epoch,
            circulating_supply: Amount::from_bits(u128::from(u64::MAX)),
            total_burned: Amount::from_bits(75),
            finalized_tx_count: u64::MAX,
            active_miners,
            state_root: root.map(Hash32),
        };
        let cases: [(Vec<NodeSample>, u32); 4] = [
            (vec![], 0),
            (vec![sample(false, 0, 99, None)], 0),
            (
                vec![
                    sample(true, u64::MAX, 17, Some([0xab; 32])),
                    sample(true, 3, 29, Some([0x3c; 32])),
                ],
                29,
            ),
            (vec![sample(true, 9, 42, None)], 42),
        ];
        for (samples, expected_active_miners) in &cases {
            for network in [NetworkProfile::TestnetBeta, NetworkProfile::Mainnet] {
                let json = explorer_json_from(samples, network, 1_800_000_000);
                // The same rule the publishing job applies: a small flat object whose text is
                // letters, digits, spaces, the Credits sign and `. , : + _ -`.
                assert!(json.len() <= 8_192, "{json}");
                assert!(json.starts_with('{') && json.ends_with('}'), "{json}");
                assert!(
                    json[1..json.len() - 1]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || " \u{2200}.,:+_-\"".contains(c)),
                    "{json}"
                );
                assert!(!json.contains("203.0.113.7"), "no node address: {json}");
                assert!(!json.contains(r#""validators""#), "{json}");
                assert!(!json.contains(r#""nodes_online_now""#), "{json}");
                assert!(
                    json.contains(&format!(r#""active_miners":{expected_active_miners}"#)),
                    "expected aggregate active_miners={expected_active_miners} in {json}"
                );
                assert_eq!(
                    extract_json_u64(&json, "active_miners"),
                    Some(u64::from(*expected_active_miners)),
                    "{json}"
                );
                let root = json
                    .split(r#""canonical_state_root":""#)
                    .nth(1)
                    .and_then(|r| r.split('"').next())
                    .unwrap();
                assert!(
                    root == "offline"
                        || (root.len() == 64 && root.bytes().all(|b| b.is_ascii_hexdigit())),
                    "{root}"
                );
            }
        }
    }

    #[test]
    fn a_name_from_a_peer_is_passed_on_only_if_it_is_plain() {
        for ok in [
            "address:0123456789abcdef",
            &"ab".repeat(32),
            "@treasury.xcr",
            "shop-7.xcr",
            &"a".repeat(140),
        ] {
            assert!(is_plain_id(ok), "{ok}");
        }
        for bad in [
            "",
            &"a".repeat(141),
            "<script>alert(1)</script>",
            "a\"b",
            "a'b",
            "a&b",
            "a b",
            "a\nb",
            "a\\b",
            "a/b",
            "caf\u{e9}",
            "a\u{2028}b",
            "a\0b",
        ] {
            assert!(!is_plain_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn canonical_state_root_uses_trusted_seed_quorum_and_inspect_verifies_canonical_root() {
        let good_root = Hash32([0x11; 32]);
        let evil_root = Hash32([0xee; 32]);
        let mk = |trusted_seed, epoch, root: Hash32| NodeSample {
            endpoint: "127.0.0.1:9501".parse().unwrap(),
            trusted_seed,
            online: true,
            epoch,
            circulating_supply: Amount::from_bits(1_000),
            total_burned: Amount::from_bits(10),
            finalized_tx_count: 50,
            active_miners: 7,
            state_root: Some(root),
        };
        // 2 honest trusted seeds vs 1 rogue trusted seed + 5 untrusted GetPeers peers claiming
        // a forged higher epoch and state root -> quorum selects the 2 honest trusted seeds!
        let samples = vec![
            mk(true, 100, good_root),
            mk(true, 100, good_root),
            mk(true, u64::MAX, evil_root),
            mk(false, u64::MAX, evil_root),
            mk(false, u64::MAX, evil_root),
            mk(false, u64::MAX, evil_root),
            mk(false, u64::MAX, evil_root),
            mk(false, u64::MAX, evil_root),
        ];
        let (chosen, synced) = select_canonical_sample(&samples);
        assert!(synced);
        let chosen = chosen.unwrap();
        assert_eq!(chosen.epoch, 100);
        assert_eq!(chosen.state_root, Some(good_root));

        // Proof verified against a forged non-canonical root MUST return false (C-4).
        assert!(!verify_inspect_reply_against_canonical(
            &StateLeaf {
                address: xcr_primitives::Address::default(),
                balance: Amount::from_bits(10),
                nonce: 1,
                daily_limit: Amount::ZERO,
                daily_spent: Amount::ZERO,
                current_day: 0,
                key_record_commitment: Hash32::ZERO,
                public_key: xcr_sdk::account_keypair(&[0u8; 32]).public_key(),
                last_touched_epoch: xcr_primitives::EpochId(0),
            },
            evil_root,
            &[],
            Some(good_root),
        ));
    }

    fn spawn_mock_rpc_peer(
        handler: impl Fn(NodeRpcRequest) -> Option<NodeRpcResponse> + Send + 'static,
    ) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let mut server =
            xcr_p2p::DatagramEndpoint::bind_loopback(0xe701, Duration::from_millis(50)).unwrap();
        let addr = server.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((src, pkt)) = server.recv_packet()
                    && let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload)
                    && let Some(resp) = handler(req)
                {
                    let _ = server.send_1rtt_raw(
                        src,
                        xcr_p2p::ChannelTag::ClientRpcResponse,
                        &resp.encode(),
                    );
                }
            }
        });
        (addr, stop)
    }

    #[test]
    fn checkout_status_rejects_oversized_or_malformed_queries_and_verifies_quorum_merkle_proof() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xcr_primitives::{Address, EpochId};
        use xcr_state::AuthenticatedStateTree;

        // 1. Oversized (> 140 chars), too-short, or non-plain queries must fail closed with
        //    400 Bad Request without emitting ANY UDP RPC packet (prevents 30 KB amplification).
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let (spy_addr, spy_stop) = spawn_mock_rpc_peer(move |_| {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            None
        });
        let spy_peers = vec![ExplorerSeed::trusted("Spy", spy_addr)];
        let min_amt = Amount::from_chips(1).unwrap();
        let oversized = "a".repeat(141);
        for bad in [
            "",
            "abc",
            &oversized,
            "<script>alert(1)</script>",
            "ab cd ef",
        ] {
            let (st, body) = build_checkout_status_response(&spy_peers, bad, min_amt, None);
            assert_eq!(st, "400 Bad Request", "bad query {bad:?}: {body}");
            assert!(body.contains(r#""paid":false"#), "{body}");
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "invalid checkout-status query must never send UDP traffic"
        );
        spy_stop.store(true, Ordering::Relaxed);

        // 2. Build a real Merkle leaf with nonce = u64::MAX (> 2^53) and balance = 500 chips.
        let kp = xcr_sdk::account_keypair(&[0x5Au8; 32]);
        let leaf = StateLeaf {
            address: kp.address(),
            balance: Amount::from_chips(500).unwrap(),
            nonce: u64::MAX,
            daily_limit: Amount::from_credits(1_000).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 1,
            key_record_commitment: Hash32::ZERO,
            public_key: kp.public_key(),
            last_touched_epoch: EpochId(42),
        };
        let tree = AuthenticatedStateTree::build(vec![leaf]);
        let canonical_root = tree.root();
        let (_, branch) = tree.prove(&leaf.address).unwrap();
        let valid_proof = branch.to_bytes();
        let target_hex = leaf.address.to_string();

        // 2a. Untrusted DHT peer (`trusted_seed = false`) alone must NEVER establish quorum
        //     or make `/api/checkout-status` report `{"paid":true}`!
        let leaf_untrusted = leaf;
        let proof_untrusted = valid_proof.clone();
        let target_untrusted = target_hex.clone();
        let (dht_addr, dht_stop) = spawn_mock_rpc_peer(move |req| match req {
            NodeRpcRequest::GetNetworkTelemetry => Some(NodeRpcResponse::NetworkTelemetry {
                epoch: EpochId(42),
                circulating_supply: Amount::from_credits(100).unwrap(),
                total_burned: Amount::ZERO,
                finalized_tx_count: u64::MAX,
                state_root: canonical_root,
                validator_address: Address::default(),
                connected_peers: 4,
                active_miners: 4,
                peers_seen_24h: 4,
            }),
            NodeRpcRequest::InspectQuery { .. } => Some(NodeRpcResponse::InspectResult {
                kind: 1,
                target_hex: target_untrusted.clone(),
                address: leaf_untrusted.address,
                balance: leaf_untrusted.balance,
                nonce: leaf_untrusted.nonce,
                daily_limit: leaf_untrusted.daily_limit,
                daily_spent: leaf_untrusted.daily_spent,
                current_day: leaf_untrusted.current_day,
                key_record_commitment: leaf_untrusted.key_record_commitment,
                public_key: leaf_untrusted.public_key,
                last_touched_epoch: leaf_untrusted.last_touched_epoch,
                epoch: EpochId(42),
                authenticated_root: canonical_root,
                inclusion_proof_bytes: proof_untrusted.clone(),
            }),
            _ => None,
        });
        let untrusted_only = vec![ExplorerSeed::untrusted("DHT-Peer-1", dht_addr)];
        let (st_untrusted, body_untrusted) =
            build_checkout_status_response(&untrusted_only, &target_hex, min_amt, None);
        assert_eq!(st_untrusted, "200 OK");
        assert_eq!(body_untrusted, r#"{"paid":false}"#);
        let snap_untrusted =
            explorer_snapshot_json_with_peers(&untrusted_only, NetworkProfile::TestnetBeta);
        assert!(snap_untrusted.contains(r#""consensus_synced":false"#));
        assert!(snap_untrusted.contains(r#""network_online":false"#));
        assert!(snap_untrusted.contains(r#""active_miners":0"#));

        // 2b. Single trusted seed returning a forged/bad Merkle proof MUST return `{"paid":false}`.
        let leaf_bad = leaf;
        let target_bad = target_hex.clone();
        let (bad_addr, bad_stop) = spawn_mock_rpc_peer(move |req| match req {
            NodeRpcRequest::GetNetworkTelemetry => Some(NodeRpcResponse::NetworkTelemetry {
                epoch: EpochId(42),
                circulating_supply: Amount::from_credits(100).unwrap(),
                total_burned: Amount::ZERO,
                finalized_tx_count: 10,
                state_root: canonical_root,
                validator_address: Address::default(),
                connected_peers: 4,
                active_miners: 4,
                peers_seen_24h: 4,
            }),
            NodeRpcRequest::InspectQuery { .. } => Some(NodeRpcResponse::InspectResult {
                kind: 1,
                target_hex: target_bad.clone(),
                address: leaf_bad.address,
                balance: leaf_bad.balance,
                nonce: leaf_bad.nonce,
                daily_limit: leaf_bad.daily_limit,
                daily_spent: leaf_bad.daily_spent,
                current_day: leaf_bad.current_day,
                key_record_commitment: leaf_bad.key_record_commitment,
                public_key: leaf_bad.public_key,
                last_touched_epoch: leaf_bad.last_touched_epoch,
                epoch: EpochId(42),
                authenticated_root: canonical_root,
                inclusion_proof_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }),
            _ => None,
        });
        let (st_forged, body_forged) = build_checkout_status_response(
            &[ExplorerSeed::trusted("BadProofSeed", bad_addr)],
            &target_hex,
            min_amt,
            None,
        );
        assert_eq!(st_forged, "200 OK");
        assert_eq!(body_forged, r#"{"paid":false}"#);
        bad_stop.store(true, Ordering::Relaxed);

        // 2c. Explicitly trusted seed returning valid Merkle proof matching `canonical_root`
        //     passes both `/api/checkout-status` AND `/api/inspect` (with lossless `nonce_str`),
        //     and propagates strictly aggregate `active_miners` into the explorer snapshot.
        let trusted_peer = vec![ExplorerSeed::trusted("TrustedSeed", dht_addr)];
        let snap_trusted =
            explorer_snapshot_json_with_peers(&trusted_peer, NetworkProfile::TestnetBeta);
        assert!(
            snap_trusted.contains(r#""network_online":true"#),
            "{snap_trusted}"
        );
        assert!(
            snap_trusted.contains(r#""active_miners":4"#),
            "{snap_trusted}"
        );
        assert!(!snap_trusted.contains("127.0.0.1"), "{snap_trusted}");
        assert!(!snap_trusted.contains("TrustedSeed"), "{snap_trusted}");
        let (st_ok, body_ok) =
            build_checkout_status_response(&trusted_peer, &target_hex, min_amt, None);
        assert_eq!(st_ok, "200 OK");
        assert!(body_ok.contains(r#""paid":true"#), "{body_ok}");
        let inspect_json = build_inspect_json(&trusted_peer, &target_hex, None);
        assert!(
            inspect_json.contains(r#""merkle_verified":true"#),
            "{inspect_json}"
        );
        assert!(
            inspect_json.contains(r#""nonce_str":"18446744073709551615""#),
            "{inspect_json}"
        );
        dht_stop.store(true, Ordering::Relaxed);

        // 2d. 3 trusted seeds: 1 rogue claiming `kind == 2` (tx paid) while 2 honest say not found
        //     -> MUST refuse `{"paid":true}` and report `root_verified:false`.
        let tx_hex = "ab".repeat(32);
        let pub_key = kp.public_key();
        let mk_tx_peer = |confirm_tx: bool, tx_id: String| {
            spawn_mock_rpc_peer(move |req| match req {
                NodeRpcRequest::GetNetworkTelemetry => Some(NodeRpcResponse::NetworkTelemetry {
                    epoch: EpochId(42),
                    circulating_supply: Amount::from_credits(100).unwrap(),
                    total_burned: Amount::ZERO,
                    finalized_tx_count: 10,
                    state_root: canonical_root,
                    validator_address: Address::default(),
                    connected_peers: 3,
                    active_miners: 3,
                    peers_seen_24h: 3,
                }),
                NodeRpcRequest::InspectQuery { .. } => {
                    if confirm_tx {
                        Some(NodeRpcResponse::InspectResult {
                            kind: 2,
                            target_hex: tx_id.clone(),
                            address: Address::default(),
                            balance: Amount::ZERO,
                            nonce: 0,
                            daily_limit: Amount::ZERO,
                            daily_spent: Amount::ZERO,
                            current_day: 0,
                            key_record_commitment: Hash32::ZERO,
                            public_key: pub_key,
                            last_touched_epoch: EpochId(42),
                            epoch: EpochId(42),
                            authenticated_root: canonical_root,
                            inclusion_proof_bytes: Vec::new(),
                        })
                    } else {
                        Some(NodeRpcResponse::InspectResult {
                            kind: 0,
                            target_hex: String::new(),
                            address: Address::default(),
                            balance: Amount::ZERO,
                            nonce: 0,
                            daily_limit: Amount::ZERO,
                            daily_spent: Amount::ZERO,
                            current_day: 0,
                            key_record_commitment: Hash32::ZERO,
                            public_key: pub_key,
                            last_touched_epoch: EpochId(0),
                            epoch: EpochId(42),
                            authenticated_root: canonical_root,
                            inclusion_proof_bytes: Vec::new(),
                        })
                    }
                }
                _ => None,
            })
        };
        let (p1, s1) = mk_tx_peer(true, tx_hex.clone());
        let (p2, s2) = mk_tx_peer(false, tx_hex.clone());
        let (p3, s3) = mk_tx_peer(false, tx_hex.clone());
        let minority_peers = vec![
            ExplorerSeed::trusted("Rogue", p1),
            ExplorerSeed::trusted("HonestA", p2),
            ExplorerSeed::trusted("HonestB", p3),
        ];
        let (st_min, body_min) =
            build_checkout_status_response(&minority_peers, &tx_hex, min_amt, None);
        assert_eq!(st_min, "200 OK");
        assert_eq!(body_min, r#"{"paid":false}"#);
        let inspect_min = build_inspect_json(&minority_peers, &tx_hex, None);
        assert!(
            inspect_min.contains(r#""root_verified":false"#),
            "{inspect_min}"
        );
        s1.store(true, Ordering::Relaxed);
        s2.store(true, Ordering::Relaxed);
        s3.store(true, Ordering::Relaxed);

        // 2e. 3 trusted seeds: 2 honest confirm `kind == 2` against `canonical_root` -> verified!
        let (q1, qs1) = mk_tx_peer(true, tx_hex.clone());
        let (q2, qs2) = mk_tx_peer(true, tx_hex.clone());
        let (q3, qs3) = mk_tx_peer(false, tx_hex.clone());
        let majority_peers = vec![
            ExplorerSeed::trusted("HonestA", q1),
            ExplorerSeed::trusted("HonestB", q2),
            ExplorerSeed::trusted("Lagging", q3),
        ];
        let (st_maj, body_maj) =
            build_checkout_status_response(&majority_peers, &tx_hex, min_amt, None);
        assert_eq!(st_maj, "200 OK");
        assert!(body_maj.contains(r#""paid":true"#), "{body_maj}");
        let inspect_maj = build_inspect_json(&majority_peers, &tx_hex, None);
        assert!(
            inspect_maj.contains(r#""root_verified":true"#),
            "{inspect_maj}"
        );
        qs1.store(true, Ordering::Relaxed);
        qs2.store(true, Ordering::Relaxed);
        qs3.store(true, Ordering::Relaxed);
    }

    #[test]
    fn explorer_html_checks_root_verified_uses_xcr_console_and_preserves_u64_precision() {
        assert!(EXPLORER_JS.contains("r.root_verified === true"));
        assert!(EXPLORER_JS.contains("Unverified Transaction Reply"));
        assert!(EXPLORER_HTML.contains("xcr-console peer"));
        assert!(EXPLORER_JS.contains("xcr-console peer"));
        assert!(EXPLORER_JS.contains("xcr-console daemon"));
        assert!(!EXPLORER_HTML.contains("xcr-node"));
        assert!(!EXPLORER_JS.contains("xcr-node"));
        assert!(EXPLORER_JS.contains("formatUintDecimal(d.finalized_tx_count_str"));
        assert!(EXPLORER_JS.contains("r.nonce_str ?? r.nonce"));
        assert!(!EXPLORER_JS.contains("Number(d.finalized_tx_count"));

        let huge = NodeSample {
            endpoint: "203.0.113.7:9501".parse().unwrap(),
            trusted_seed: true,
            online: true,
            epoch: 7,
            circulating_supply: Amount::from_credits(10).unwrap(),
            total_burned: Amount::ZERO,
            finalized_tx_count: u64::MAX,
            active_miners: 12,
            state_root: Some(Hash32([0x44; 32])),
        };
        let json = explorer_json_from(&[huge], NetworkProfile::Mainnet, 1_800_000_000);
        assert!(
            json.contains(r#""finalized_tx_count":18446744073709551615"#),
            "{json}"
        );
        assert!(
            json.contains(r#""finalized_tx_count_str":"18446744073709551615""#),
            "{json}"
        );
        assert!(json.contains(r#""active_miners":12"#), "{json}");
        assert!(!json.contains("203.0.113.7"), "{json}");
    }

    #[test]
    fn healthz_reports_missing_fresh_and_critically_stale_snapshots() {
        let (st_missing, body_missing) = build_healthz_response(None, 3);
        assert_eq!(st_missing, "503 Service Unavailable");
        assert_eq!(
            body_missing,
            r#"{"ok":false,"snapshot_age_secs":null,"stale":true,"peers_configured":3}"#
        );

        let fresh = CachedExplorerSnapshot {
            fetched_at: Instant::now(),
            json: String::new(),
            quorum: None,
        };
        let (st_fresh, body_fresh) = build_healthz_response(Some(&fresh), 4);
        assert_eq!(st_fresh, "200 OK");
        assert!(body_fresh.contains(r#""ok":true"#), "{body_fresh}");
        assert!(body_fresh.contains(r#""stale":false"#), "{body_fresh}");
        assert!(
            body_fresh.contains(r#""peers_configured":4"#),
            "{body_fresh}"
        );

        if let Some(old_instant) =
            Instant::now().checked_sub(Duration::from_secs(HEALTHZ_STALE_AFTER_SECS + 10))
        {
            let stale = CachedExplorerSnapshot {
                fetched_at: old_instant,
                json: String::new(),
                quorum: None,
            };
            let (st_stale, body_stale) = build_healthz_response(Some(&stale), 2);
            assert_eq!(st_stale, "503 Service Unavailable");
            assert!(body_stale.contains(r#""ok":false"#), "{body_stale}");
            assert!(body_stale.contains(r#""stale":true"#), "{body_stale}");
            assert!(
                body_stale.contains(r#""peers_configured":2"#),
                "{body_stale}"
            );
        }
    }
}
