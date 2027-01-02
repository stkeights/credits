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

//! Calls that ask a node about itself or the chain: status, telemetry, light-client balance
//! proofs, supply, admin requests and the Mainnet genesis unlock.

use crate::wallet_file::WalletFile;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::custody_codecs::{
    ROOT_PIN_MAGIC, ROOT_PIN_MAGIC_V2, open_root_pin_envelope, try_seal_root_pin_envelope_v2,
};
use xcr_crypto::os_random_fill;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::{StateLeaf, verify_account_inclusion_proof};

use crate::wallet_file::{
    cli_network, cli_read_activity_history, cli_sidecar_path_for_role,
    load_wallet_seed_with_role_zeroizing, network_file_name,
};
use xcr_sdk::SlotRole;

pub(crate) const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ROOT_PIN_ENTRIES: usize = 64;

/// Sends one request to a node and waits for its answer: [`xcr_p2p::rpc_call`], and the one
/// place every request this crate makes goes through. A wallet opened with its duress PIN
/// raises its silent SOS from here ([`crate::silent_sos::observe`]), whichever function sent
/// the request, so no way of moving money can be added that forgets to.
pub(crate) fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let response = xcr_p2p::rpc_call(node_addr, request, timeout);
    if let Ok(response) = &response {
        crate::silent_sos::observe(node_addr, request, response);
    }
    response
}

/// [`xcr_p2p::PersistentRpcChannel`], with every call passed through the same place as
/// [`rpc_call`].
pub(crate) struct PersistentRpcChannel {
    inner: xcr_p2p::PersistentRpcChannel,
    node_addr: SocketAddr,
}

impl PersistentRpcChannel {
    pub(crate) fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: xcr_p2p::PersistentRpcChannel::connect(node_addr)?,
            node_addr,
        })
    }

    pub(crate) fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let response = self.inner.call(request, timeout);
        if let Ok(response) = &response {
            crate::silent_sos::observe(self.node_addr, request, response);
        }
        response
    }
}

/// Builds a tax CSV from the wallet's encrypted local history, optionally for one UTC year.
/// Returns the CSV and how many payments it lists. Reads only local files.
pub fn cli_tax_export(wallet_path: &WalletFile, year: Option<i64>) -> io::Result<(String, usize)> {
    let entries = cli_read_activity_history(wallet_path)?;
    let csv = xcr_sdk::tax_csv(&entries, year);
    let rows = csv.lines().count().saturating_sub(1);
    Ok((csv, rows))
}

/// Verified Suite `0x04` recursive checkpoint reply returned by [`fetch_recursive_checkpoint`]
/// (`NodeRpcRequest::GetRecursiveCheckpoint`, tag `253/156`, `[S5-E6]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveCheckpointReply {
    pub found: bool,
    pub proof_suite_id: u8,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub state_root: Hash32,
    pub committee_root: Hash32,
    pub checkpoint_bytes: Vec<u8>,
}

/// Requests a Suite `0x04` recursive `VerifiedEpochCheckpoint` bridging `from_epoch` to
/// `to_epoch` (or latest tip when `None`, `tag 253/156`, `[S5-E6]`), enforcing the wire size cap
/// (`MAX_RECURSIVE_CHECKPOINT_BYTES = 512 KiB`) and `PROOF_SUITE_RECURSIVE_STARK` (`0x04`).
pub fn fetch_recursive_checkpoint(
    node_addr: SocketAddr,
    from_epoch: u64,
    to_epoch: Option<u64>,
) -> io::Result<RecursiveCheckpointReply> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetRecursiveCheckpoint {
            from_epoch,
            to_epoch,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::RecursiveCheckpoint {
            found,
            proof_suite_id,
            from_epoch: resp_from,
            to_epoch: resp_to,
            state_root,
            committee_root,
            checkpoint_bytes,
        } => {
            if checkpoint_bytes.len() > xcr_p2p::rpc::MAX_RECURSIVE_CHECKPOINT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RecursiveCheckpoint exceeded MAX_RECURSIVE_CHECKPOINT_BYTES",
                ));
            }
            if found && proof_suite_id != xcr_sdk::PROOF_SUITE_RECURSIVE_STARK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "SECURITY ALERT: RecursiveCheckpoint returned non-0x04 proof suite 0x{proof_suite_id:02x}"
                    ),
                ));
            }
            Ok(RecursiveCheckpointReply {
                found,
                proof_suite_id,
                from_epoch: resp_from,
                to_epoch: resp_to,
                state_root,
                committee_root,
                checkpoint_bytes,
            })
        }
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetRecursiveCheckpoint reply: {other:?}"),
        )),
    }
}

/// Syncs a [`xcr_sdk::MobileLightClient`] across arbitrary epoch spans (e.g. 100 or 1,000 years
/// in `O(1)` `< 100 KiB`) via Suite `0x04` recursive checkpoint verification (`GetRecursiveCheckpoint`
/// tag `253` -> [`xcr_sdk::MobileLightClient::advance_with_recursive_checkpoint`], `[S5-E6]`).
pub fn sync_light_client_via_recursive_checkpoint(
    client: &mut xcr_sdk::MobileLightClient,
    node_addr: SocketAddr,
    to_epoch: Option<u64>,
) -> io::Result<RecursiveCheckpointReply> {
    let from_epoch = client.verifier().latest_epoch.0;
    let reply = fetch_recursive_checkpoint(node_addr, from_epoch, to_epoch)?;
    if !reply.found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("node has no Suite 0x04 recursive checkpoint from epoch {from_epoch}"),
        ));
    }
    client
        .advance_with_recursive_checkpoint(&reply.checkpoint_bytes)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SECURITY ALERT: Suite 0x04 recursive checkpoint rejected: {e:?}"),
            )
        })?;
    if client.verifier().latest_state_root != reply.state_root
        || client.verifier().latest_epoch.0 != reply.to_epoch
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: RecursiveCheckpoint metadata disagreed with verified STARK proof",
        ));
    }
    Ok(reply)
}

/// Like [`sync_light_client_via_recursive_checkpoint`] with explicit inner/outer STARK parameters
/// (still enforcing `xcr_stark` security floors and Layer-0 committee-quorum v2).
pub fn sync_light_client_via_recursive_checkpoint_with_params(
    client: &mut xcr_sdk::MobileLightClient,
    node_addr: SocketAddr,
    to_epoch: Option<u64>,
    inner_params: &xcr_stark::StarkParams,
    outer_params: &xcr_stark::StarkParams,
) -> io::Result<RecursiveCheckpointReply> {
    let from_epoch = client.verifier().latest_epoch.0;
    let reply = fetch_recursive_checkpoint(node_addr, from_epoch, to_epoch)?;
    if !reply.found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("node has no Suite 0x04 recursive checkpoint from epoch {from_epoch}"),
        ));
    }
    client
        .advance_with_recursive_checkpoint_with_params(
            &reply.checkpoint_bytes,
            inner_params,
            outer_params,
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SECURITY ALERT: Suite 0x04 recursive checkpoint rejected: {e:?}"),
            )
        })?;
    if client.verifier().latest_state_root != reply.state_root
        || client.verifier().latest_epoch.0 != reply.to_epoch
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: RecursiveCheckpoint metadata disagreed with verified STARK proof",
        ));
    }
    Ok(reply)
}

/// Queries live node status (`epoch`, `circulating_supply`, `state_root`, etc.) over UDP.
pub fn cli_get_status(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)
}

/// Queries extended live node telemetry (`connected_peers`, `active_miners`, etc.) over UDP,
/// falling back to `GetStatus` on older nodes.
pub fn cli_get_telemetry(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    if let Ok(resp @ NodeRpcResponse::NetworkTelemetry { .. }) = rpc_call(
        node_addr,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(2_000),
    ) {
        return Ok(resp);
    }
    cli_get_status(node_addr)
}

/// Elastic fee-market snapshot returned by [`cli_get_fee_market`] (`NodeRpcRequest::GetFeeMarket`,
/// tag `237` -> `NodeRpcResponse::FeeMarketInfo`, tag `144`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeMarketSnapshot {
    pub epoch: EpochId,
    pub elastic_active: bool,
    /// Active fast-pay base lane minimum fee (`fast_pay_min_fee_bits`).
    pub base_fee: Amount,
    pub fast_pay_min_fee: Amount,
    pub contract_min_fee: Amount,
    pub pool_min_fee: Amount,
}

/// Queries the active epoch's elastic fee market lane floors from `node_addr`
/// (`NodeRpcRequest::GetFeeMarket`, tag `237`).
pub fn cli_get_fee_market(node_addr: SocketAddr) -> io::Result<FeeMarketSnapshot> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetFeeMarket,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::FeeMarketInfo {
            epoch,
            elastic_active,
            fast_pay_min_fee_bits,
            contract_min_fee_bits,
            pool_min_fee_bits,
        } => {
            let fast_pay_min_fee = Amount::from_bits(fast_pay_min_fee_bits);
            Ok(FeeMarketSnapshot {
                epoch,
                elastic_active,
                base_fee: fast_pay_min_fee,
                fast_pay_min_fee,
                contract_min_fee: Amount::from_bits(contract_min_fee_bits),
                pool_min_fee: Amount::from_bits(pool_min_fee_bits),
            })
        }
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetFeeMarket reply: {other:?}"),
        )),
    }
}

/// Sealed work-per-credit EMA rate and latest epoch totals (`GetWorkCreditRate`, tag `235` ->
/// `NodeRpcResponse::WorkCreditRate`, tag `142`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkCreditRateSnapshot {
    pub epoch: EpochId,
    pub work_per_credit_micros_ema: u64,
    pub last_verified_work: u64,
    pub last_distributed: Amount,
}

/// Queries the sealed work-per-credit EMA rate and latest epoch totals from `node_addr`
/// (`NodeRpcRequest::GetWorkCreditRate`, tag `235`).
pub fn cli_get_work_credit_rate(node_addr: SocketAddr) -> io::Result<WorkCreditRateSnapshot> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetWorkCreditRate,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::WorkCreditRate {
            epoch,
            work_per_credit_micros_ema,
            last_verified_work,
            last_distributed_bits,
        } => Ok(WorkCreditRateSnapshot {
            epoch,
            work_per_credit_micros_ema,
            last_verified_work,
            last_distributed: Amount::from_bits(last_distributed_bits),
        }),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetWorkCreditRate reply: {other:?}"),
        )),
    }
}

/// Versioned cryptographic state commitment envelope (`GetStateCommitment`, tag `236` ->
/// `NodeRpcResponse::StateCommitmentInfo`, tag `143`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateCommitmentSnapshot {
    pub epoch: EpochId,
    pub commitment_bytes: Vec<u8>,
}

/// Queries the active epoch's versioned cryptographic state commitment envelope from `node_addr`
/// (`NodeRpcRequest::GetStateCommitment`, tag `236`).
pub fn cli_get_state_commitment(node_addr: SocketAddr) -> io::Result<StateCommitmentSnapshot> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetStateCommitment,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::StateCommitmentInfo {
            epoch,
            commitment_bytes,
        } => Ok(StateCommitmentSnapshot {
            epoch,
            commitment_bytes,
        }),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStateCommitment reply: {other:?}"),
        )),
    }
}

/// Queries signed transport locator records for `node` (or all known peers when `None`) from
/// `node_addr` (`NodeRpcRequest::GetTransportLocators`, tag `238` ->
/// `NodeRpcResponse::TransportLocators`, tag `145`).
pub fn cli_get_transport_locators(
    node: Option<Address>,
    node_addr: SocketAddr,
) -> io::Result<Vec<Vec<u8>>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetTransportLocators { node },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::TransportLocators { records } => Ok(records),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetTransportLocators reply: {other:?}"),
        )),
    }
}

/// Cross-zone locality bridge commitment delivery status (`SubmitLocalityBridgeCommit`, tag `239`
/// and `GetLocalityBridgeStatus`, tag `240` -> `NodeRpcResponse::LocalityBridgeStatus`, tag `146`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalityBridgeStatusSnapshot {
    pub accepted: bool,
    pub nullifier: Hash32,
    pub pending_outbox: u64,
    pub delivered_count: u64,
    pub message: String,
}

/// Submits a cross-zone locality bridge burn/claim commitment to a local admin node
/// (`NodeRpcRequest::SubmitLocalityBridgeCommit`, tag `239`, authenticated via `admin.cookie`).
#[allow(clippy::too_many_arguments)]
pub fn cli_submit_locality_bridge_commit(
    source_zone_id: u32,
    target_zone_id: u32,
    source_epoch: EpochId,
    burned_on_source: Amount,
    claimable_on_target: Amount,
    stark_state_root: Hash32,
    target_locator_bytes: Vec<u8>,
    node_addr: SocketAddr,
) -> io::Result<LocalityBridgeStatusSnapshot> {
    let req = wrap_admin_rpc(
        node_addr,
        NodeRpcRequest::SubmitLocalityBridgeCommit {
            source_zone_id,
            target_zone_id,
            source_epoch,
            burned_on_source,
            claimable_on_target,
            stark_state_root,
            target_locator_bytes,
        },
    )?;
    match rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::LocalityBridgeStatus {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        } => Ok(LocalityBridgeStatusSnapshot {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        }),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected SubmitLocalityBridgeCommit reply: {other:?}"),
        )),
    }
}

/// Queries delivery status of a cross-zone locality bridge commitment by its `nullifier`
/// (`NodeRpcRequest::GetLocalityBridgeStatus`, tag `240`).
pub fn cli_get_locality_bridge_status(
    nullifier: Hash32,
    node_addr: SocketAddr,
) -> io::Result<LocalityBridgeStatusSnapshot> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetLocalityBridgeStatus { nullifier },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LocalityBridgeStatus {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        } => Ok(LocalityBridgeStatusSnapshot {
            accepted,
            nullifier,
            pending_outbox,
            delivered_count,
            message,
        }),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetLocalityBridgeStatus reply: {other:?}"),
        )),
    }
}

/// Sidecar path (`<wallet>.rootpin`) holding AEAD-sealed monotonic `(epoch, state_root)` pins
/// for non-loopback remote RPC nodes keyed by `(network, node_ip_class)`.
pub fn root_pin_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".rootpin");
    PathBuf::from(name)
}

/// Role-isolated monotonic root-pin sidecar path (`H-04`): real wallets store `<wallet>.rootpin`,
/// while duress decoy sessions use an isolated slot-fingerprinted path so real pins are neither
/// disclosed nor modified.
pub(crate) fn root_pin_path_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: SlotRole,
) -> PathBuf {
    if role.is_decoy() {
        cli_sidecar_path_for_role(wallet_path, seed, role, "rootpin")
    } else {
        root_pin_path(wallet_path)
    }
}

/// Classifies `node_addr` into `"public"` or `"lan"` for monotonic root pinning, or `None` for
/// loopback nodes (`127.0.0.1` / `::1`) so ephemeral local dev/test nodes can restart freely.
pub fn node_ip_class(node_addr: SocketAddr) -> Option<&'static str> {
    let canon = xcr_p2p::canonical_peer_addr(node_addr);
    if canon.ip().is_loopback() {
        None
    } else if xcr_p2p::is_public_ip(&canon.ip()) {
        Some("public")
    } else {
        Some("lan")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RootPinEntry {
    network: String,
    ip_class: String,
    highest_epoch: u64,
    state_root: Hash32,
}

fn load_root_pins(pin_path: &Path, seed: &[u8; 32]) -> io::Result<Vec<RootPinEntry>> {
    let raw = match fs::read(pin_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if raw.len() < 8 + 12 + 4 + 16 || (raw[..8] != ROOT_PIN_MAGIC_V2 && raw[..8] != ROOT_PIN_MAGIC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: malformed <wallet>.rootpin header",
        ));
    }
    let data = open_root_pin_envelope(seed, &raw).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: <wallet>.rootpin failed AEAD authentication tag check",
        )
    })?;
    let mut pos = 0usize;
    let take_u32 = |buf: &[u8], p: &mut usize| -> Option<u32> {
        let s = buf.get(*p..*p + 4)?;
        *p += 4;
        Some(u32::from_le_bytes(s.try_into().ok()?))
    };
    let take_str = |buf: &[u8], p: &mut usize| -> Option<String> {
        let len = take_u32(buf, p)? as usize;
        if len > 64 {
            return None;
        }
        let s = buf.get(*p..*p + len)?;
        *p += len;
        String::from_utf8(s.to_vec()).ok()
    };
    let Some(count) = take_u32(&data, &mut pos) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated <wallet>.rootpin entry count",
        ));
    };
    if count as usize > MAX_ROOT_PIN_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "<wallet>.rootpin exceeded entry bound",
        ));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (Some(network), Some(ip_class)) =
            (take_str(&data, &mut pos), take_str(&data, &mut pos))
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed <wallet>.rootpin entry key",
            ));
        };
        let Some(ep_bytes) = data.get(pos..pos + 8) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated <wallet>.rootpin epoch",
            ));
        };
        pos += 8;
        let ep_arr: [u8; 8] = ep_bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid rootpin epoch"))?;
        let highest_epoch = u64::from_le_bytes(ep_arr);
        let Some(root_bytes) = data.get(pos..pos + 32) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated <wallet>.rootpin state_root",
            ));
        };
        pos += 32;
        let root_arr: [u8; 32] = root_bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid rootpin root"))?;
        let state_root = Hash32::from_bytes(root_arr);
        entries.push(RootPinEntry {
            network,
            ip_class,
            highest_epoch,
            state_root,
        });
    }
    Ok(entries)
}

fn save_root_pins(pin_path: &Path, seed: &[u8; 32], entries: &[RootPinEntry]) -> io::Result<()> {
    let mut pt = Vec::with_capacity(4 + entries.len() * 64);
    pt.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        pt.extend_from_slice(&(e.network.len() as u32).to_le_bytes());
        pt.extend_from_slice(e.network.as_bytes());
        pt.extend_from_slice(&(e.ip_class.len() as u32).to_le_bytes());
        pt.extend_from_slice(e.ip_class.as_bytes());
        pt.extend_from_slice(&e.highest_epoch.to_le_bytes());
        pt.extend_from_slice(e.state_root.as_bytes());
    }
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if nonce != [0u8; 24] {
            break;
        }
    }
    let out = try_seal_root_pin_envelope_v2(seed, &pt, nonce)
        .ok_or_else(|| io::Error::other("failed to seal <wallet>.rootpin envelope"))?;
    xcr_sdk::owner_only::write_owner_only_file(pin_path, &out)
}

/// Read-only monotonic check against `pin_path` (blocks rollback/equivocation WITHOUT advancing
/// or writing `<wallet>.rootpin` before cryptographic proof verification succeeds, `16 H-01`).
pub(crate) fn check_monotonic_root_pin_at(
    pin_path: &Path,
    seed: &[u8; 32],
    network: NetworkProfile,
    node_addr: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
) -> io::Result<()> {
    let Some(ip_class) = node_ip_class(node_addr) else {
        return Ok(());
    };
    if state_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: refusing all-zero state_root",
        ));
    }
    let net_name = network_file_name(network);
    let entries = load_root_pins(pin_path, seed)?;
    if let Some(existing) = entries
        .iter()
        .find(|e| e.network == net_name && e.ip_class == ip_class)
    {
        if epoch.0 < existing.highest_epoch {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "SECURITY ALERT: remote node {node_addr} rolled back epoch from {} to {}!",
                    existing.highest_epoch, epoch.0
                ),
            ));
        }
        if epoch.0 == existing.highest_epoch && state_root != existing.state_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "SECURITY ALERT: remote node {node_addr} equivocated state_root at epoch {} (got {state_root}, pinned {})!",
                    epoch.0, existing.state_root
                ),
            ));
        }
    }
    Ok(())
}

/// Read-only monotonic root-pin check against `<wallet>.rootpin` (`16 H-01`).
pub(crate) fn check_monotonic_root_pin(
    wallet_path: &Path,
    seed: &[u8; 32],
    network: NetworkProfile,
    node_addr: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
) -> io::Result<()> {
    check_monotonic_root_pin_at(
        &root_pin_path(wallet_path),
        seed,
        network,
        node_addr,
        epoch,
        state_root,
    )
}

/// Enforces and records monotonic `(highest_epoch, state_root)` pinning at an explicit `pin_path`.
/// Callers MUST invoke this ONLY AFTER cryptographic proof/quorum verification succeeds (`16 H-01`).
pub(crate) fn enforce_monotonic_root_pin_at(
    pin_path: &Path,
    seed: &[u8; 32],
    network: NetworkProfile,
    node_addr: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
) -> io::Result<()> {
    let Some(ip_class) = node_ip_class(node_addr) else {
        return Ok(());
    };
    if state_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: refusing to pin all-zero state_root",
        ));
    }
    let net_name = network_file_name(network);
    let mut entries = load_root_pins(pin_path, seed)?;
    if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.network == net_name && e.ip_class == ip_class)
    {
        if epoch.0 < existing.highest_epoch {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "SECURITY ALERT: remote node {node_addr} rolled back epoch from {} to {}!",
                    existing.highest_epoch, epoch.0
                ),
            ));
        }
        if epoch.0 == existing.highest_epoch {
            if state_root != existing.state_root {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "SECURITY ALERT: remote node {node_addr} equivocated state_root at epoch {} (got {state_root}, pinned {})!",
                        epoch.0, existing.state_root
                    ),
                ));
            }
            return Ok(());
        }
        existing.highest_epoch = epoch.0;
        existing.state_root = state_root;
    } else {
        if entries.len() >= MAX_ROOT_PIN_ENTRIES {
            entries.remove(0);
        }
        entries.push(RootPinEntry {
            network: net_name.to_owned(),
            ip_class: ip_class.to_owned(),
            highest_epoch: epoch.0,
            state_root,
        });
    }
    save_root_pins(pin_path, seed, &entries)
}

/// Enforces and records monotonic `(highest_epoch, state_root)` pinning in `<wallet>.rootpin`
/// when querying a non-loopback remote node (`!node_addr.ip().is_loopback()`).
///
/// Rejects any reply whose `epoch < highest_epoch` (rollback attack) or whose same-epoch
/// `state_root != pinned_root` (equivocation attack).
pub fn enforce_monotonic_root_pin(
    wallet_path: &Path,
    seed: &[u8; 32],
    network: NetworkProfile,
    node_addr: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
) -> io::Result<()> {
    enforce_monotonic_root_pin_at(
        &root_pin_path(wallet_path),
        seed,
        network,
        node_addr,
        epoch,
        state_root,
    )
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// against a caller-pinned `expected_state_root` (such as `MobileLightClient::latest_state_root`
/// or a peer-corroborated `AuthenticatedStateTree` root), honoring rotated account bindings
/// (`C-30b`).
pub fn cli_verify_light_balance_against_root(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    expected_state_root: Hash32,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    if expected_state_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to verify LightAccountProof against all-zero state root",
        ));
    }
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    verify_light_account_for_address(address, node_addr, Some(expected_state_root))
}

type VerifiedLightAccount = (Address, Amount, u64, usize, Hash32);

fn verify_light_account_with_light_client(
    address: Address,
    node_addr: SocketAddr,
    light_client: &xcr_sdk::MobileLightClient,
) -> io::Result<(VerifiedLightAccount, Amount)> {
    let certified_root = light_client.latest_state_root;
    if certified_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to verify LightAccountProof against all-zero MobileLightClient state root",
        ));
    }
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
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
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account not present in node's AuthenticatedStateTree",
        ));
    };
    if authenticated_root != certified_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: untrusted RPC returned authenticated_root {authenticated_root}, expected certified root {certified_root}!"
            ),
        ));
    }
    let leaf = StateLeaf {
        address,
        public_key,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        last_touched_epoch,
        key_record_commitment,
    };
    let committed_supply = light_client
        .verify_account_inclusion_and_supply(&inclusion_proof_bytes, &leaf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("SECURITY ALERT: {e}")))?;
    Ok((
        (
            address,
            balance,
            nonce,
            inclusion_proof_bytes.len(),
            authenticated_root,
        ),
        committed_supply,
    ))
}

/// Verifies the wallet's `Account` Merkle proof directly against a quorum-certified
/// [`xcr_sdk::MobileLightClient`] root, extracting and verifying the Merkle-committed
/// `circulating_supply_bits` from [`xcr_sdk::RadixAccountProof`] (`XRP3`) bounded by
/// `emission_ceiling_at(epoch)` (`DA-C4-01`), and persisting the monotonic `<wallet>.rootpin`
/// ONLY AFTER cryptographic proof verification succeeds (`16 H-01`).
pub fn cli_verify_light_balance_with_light_client(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    light_client: &xcr_sdk::MobileLightClient,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let network = cli_network();
    if !light_client.is_pinned() && network != NetworkProfile::LocalDevnet {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: refusing unpinned MobileLightClient on Mainnet/Testnet",
        ));
    }
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let pin_path = root_pin_path_for_role(wallet_path.path(), master.as_bytes(), role);
    let certified_epoch = light_client.latest_epoch;
    let certified_root = light_client.latest_state_root;
    if certified_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to verify LightAccountProof against all-zero MobileLightClient state root",
        ));
    }
    check_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        node_addr,
        certified_epoch,
        certified_root,
    )?;
    let (verified, _committed_supply) =
        verify_light_account_with_light_client(address, node_addr, light_client)?;
    enforce_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        node_addr,
        certified_epoch,
        certified_root,
    )?;
    Ok(verified)
}

/// Trustless end-to-end light balance verification (`16 H-01`, `DA-C4-01`): advances
/// `light_client` via a quorum-certified Suite `0x04` recursive checkpoint from `node_addr`,
/// verifies the Merkle `RadixAccountProof` (`XRP3`) and its Merkle-committed
/// `circulating_supply_bits` (bounded by `emission_ceiling_at(epoch)`) against the certified
/// `light_client.latest_state_root`, updates `light_client.circulating_supply` to that proven
/// supply, and persists `<wallet>.rootpin` ONLY AFTER both the recursive checkpoint and Merkle
/// proof succeed.
pub fn cli_verify_light_balance_certified(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    light_client: &mut xcr_sdk::MobileLightClient,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let network = cli_network();
    if !light_client.is_pinned() && network != NetworkProfile::LocalDevnet {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: refusing unpinned MobileLightClient on Mainnet/Testnet",
        ));
    }
    match sync_light_client_via_recursive_checkpoint(light_client, node_addr, None) {
        Ok(_) => {}
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && light_client.latest_state_root != Hash32::ZERO =>
        {
            // Node has no newer checkpoint beyond the already-certified anchor epoch; proceed
            // ONLY if the already-certified root is still current (verified below against the
            // Merkle proof).
        }
        Err(e) => return Err(e),
    }
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let pin_path = root_pin_path_for_role(wallet_path.path(), master.as_bytes(), role);
    let certified_epoch = light_client.latest_epoch;
    let certified_root = light_client.latest_state_root;
    if certified_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to verify LightAccountProof against all-zero MobileLightClient state root",
        ));
    }
    check_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        node_addr,
        certified_epoch,
        certified_root,
    )?;
    let (verified, committed_supply) =
        verify_light_account_with_light_client(address, node_addr, light_client)?;
    light_client.circulating_supply = committed_supply;
    enforce_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        node_addr,
        certified_epoch,
        certified_root,
    )?;
    Ok(verified)
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// against the node's live `GetStatus` root.
///
/// Binds `GetLightAccountProof`'s `authenticated_root` strictly to `GetStatus`'s `state_root`
/// (retrying once across an epoch boundary), bounds the reported balance against
/// `circulating_supply`, and checks read-only monotonic rollback against any existing
/// `<wallet>.rootpin` (`IFR-05`).
///
/// **Security (`IFR-05`):** NEVER mutates `<wallet>.rootpin` from uncertified `GetStatus`
/// replies so a malicious node reporting `EpochId(u64::MAX)` can never brick the wallet's
/// monotonic rootpin. Only [`cli_verify_light_balance_certified`] and
/// [`cli_verify_light_balance_with_light_client`] (after cryptographic quorum/light-client
/// verification) advance `<wallet>.rootpin`.
pub fn cli_verify_light_balance(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let network = cli_network();
    let pin_path = root_pin_path_for_role(wallet_path.path(), master.as_bytes(), role);

    let (status_epoch, status_root, max_supply) =
        query_live_status_epoch_root_and_supply(node_addr)?;
    if status_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: node GetStatus returned an uninitialized all-zero state_root",
        ));
    }
    check_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        node_addr,
        status_epoch,
        status_root,
    )?;

    match verify_light_account_for_address(address, node_addr, Some(status_root)) {
        Ok(verified) if verified.1 <= max_supply => Ok(verified),
        Ok(_) | Err(_) => {
            // An epoch seal may have landed between `GetStatus` and `GetLightAccountProof`:
            // re-fetch status once and require strict root + supply agreement on the retry.
            let (retry_epoch, retry_root, retry_supply) =
                query_live_status_epoch_root_and_supply(node_addr)?;
            if retry_root == Hash32::ZERO {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: node GetStatus returned an uninitialized all-zero state_root",
                ));
            }
            if retry_epoch.0 < status_epoch.0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "SECURITY ALERT: node {node_addr} rolled back epoch from {} to {} during verification!",
                        status_epoch.0, retry_epoch.0
                    ),
                ));
            }
            check_monotonic_root_pin_at(
                &pin_path,
                master.as_bytes(),
                network,
                node_addr,
                retry_epoch,
                retry_root,
            )?;
            let verified = verify_light_account_for_address(address, node_addr, Some(retry_root))?;
            if verified.1 > retry_supply {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: LightAccountProof balance exceeds node GetStatus circulating_supply!",
                ));
            }
            Ok(verified)
        }
    }
}

/// Multi-peer corroborated light-client balance verification: queries `GetStatus` from
/// `witness_peers`, requires every reachable witness at the same epoch to agree on `state_root`,
/// verifies the Merkle `StateInclusionProof` from `primary_node` against that corroborated root,
/// and persists `<wallet>.rootpin` ONLY AFTER witness unanimity AND proof verification succeed
/// (`16 H-01`, `C-30b`, `H-04`).
pub fn cli_verify_light_balance_corroborated(
    wallet_path: &WalletFile,
    primary_node: SocketAddr,
    witness_peers: &[SocketAddr],
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let primary_canon = xcr_p2p::canonical_peer_addr(primary_node);
    let mut distinct_witnesses: Vec<SocketAddr> = Vec::with_capacity(witness_peers.len());
    for &peer in witness_peers {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        if canon != primary_canon
            && !distinct_witnesses
                .iter()
                .any(|p| xcr_p2p::canonical_peer_addr(*p) == canon)
        {
            distinct_witnesses.push(peer);
        }
    }
    if distinct_witnesses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "light balance corroboration requires at least one witness peer distinct from primary_node",
        ));
    }

    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let network = cli_network();
    let pin_path = root_pin_path_for_role(wallet_path.path(), master.as_bytes(), role);

    let (mut primary_epoch, mut primary_root, mut max_supply) =
        query_live_status_epoch_root_and_supply(primary_node)?;
    if primary_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: primary node returned an uninitialized all-zero state_root",
        ));
    }
    check_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        primary_node,
        primary_epoch,
        primary_root,
    )?;

    let mut witness_observations: Vec<(SocketAddr, EpochId, Hash32, Amount)> =
        Vec::with_capacity(distinct_witnesses.len());
    for &witness in &distinct_witnesses {
        let Ok((w_epoch, w_root, w_supply)) = query_live_status_epoch_root_and_supply(witness)
        else {
            continue;
        };
        if w_root == Hash32::ZERO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "SECURITY ALERT: witness peer {witness} returned an uninitialized all-zero state_root"
                ),
            ));
        }
        check_monotonic_root_pin_at(
            &pin_path,
            master.as_bytes(),
            network,
            witness,
            w_epoch,
            w_root,
        )?;
        witness_observations.push((witness, w_epoch, w_root, w_supply));
    }

    if witness_observations.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no witness peers were reachable to corroborate state_root",
        ));
    }

    // If an epoch boundary crossed right after reading `primary_node` so witnesses are already
    // on the next epoch, refresh `primary_node` once before checking same-epoch unanimity.
    if !witness_observations
        .iter()
        .any(|(_, ep, _, _)| *ep == primary_epoch)
        && witness_observations
            .iter()
            .any(|(_, ep, _, _)| ep.0 > primary_epoch.0)
    {
        let (re_epoch, re_root, re_supply) = query_live_status_epoch_root_and_supply(primary_node)?;
        if re_root == Hash32::ZERO || re_epoch.0 < primary_epoch.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: primary node returned invalid status on epoch refresh",
            ));
        }
        check_monotonic_root_pin_at(
            &pin_path,
            master.as_bytes(),
            network,
            primary_node,
            re_epoch,
            re_root,
        )?;
        primary_epoch = re_epoch;
        primary_root = re_root;
        max_supply = re_supply;
    }

    let mut corroborated_count = 0usize;
    for &(witness, w_epoch, w_root, w_supply) in &witness_observations {
        if w_epoch == primary_epoch {
            if w_root != primary_root {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "SECURITY ALERT: witness peer {witness} disagreed on state_root at epoch {} (witness {w_root}, primary {primary_root})!",
                        primary_epoch.0
                    ),
                ));
            }
            corroborated_count += 1;
            if w_supply < max_supply {
                max_supply = w_supply;
            }
        }
    }
    if corroborated_count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!(
                "no reachable witness peer at epoch {} corroborated primary node's state_root",
                primary_epoch.0
            ),
        ));
    }

    let verified = verify_light_account_for_address(address, primary_node, Some(primary_root))?;
    if verified.1 > max_supply {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: LightAccountProof balance exceeds corroborated circulating_supply!",
        ));
    }
    enforce_monotonic_root_pin_at(
        &pin_path,
        master.as_bytes(),
        network,
        primary_node,
        primary_epoch,
        primary_root,
    )?;
    Ok(verified)
}

fn query_live_status_epoch_root_and_supply(
    node_addr: SocketAddr,
) -> io::Result<(EpochId, Hash32, Amount)> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status {
            epoch,
            state_root,
            circulating_supply,
            ..
        }
        | NodeRpcResponse::NetworkTelemetry {
            epoch,
            state_root,
            circulating_supply,
            ..
        } => Ok((epoch, state_root, circulating_supply)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus reply: {other:?}"),
        )),
    }
}

fn verify_light_account_for_address(
    address: Address,
    node_addr: SocketAddr,
    expected_root: Option<Hash32>,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    verify_light_account_proof_response(address, resp, expected_root)
}

fn verify_light_account_proof_response(
    address: Address,
    resp: NodeRpcResponse,
    expected_root: Option<Hash32>,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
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
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account not present in node's AuthenticatedStateTree",
        ));
    };

    if authenticated_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned all-zero authenticated_root!",
        ));
    }
    if let Some(expected) = expected_root
        && authenticated_root != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: untrusted RPC returned authenticated_root {authenticated_root}, expected {expected}!"
            ),
        ));
    }

    let leaf = StateLeaf {
        address,
        public_key,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        last_touched_epoch,
        key_record_commitment,
    };
    if !verify_account_inclusion_proof(&inclusion_proof_bytes, &leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned forged balance failing Merkle verification!",
        ));
    }
    Ok((
        address,
        balance,
        nonce,
        inclusion_proof_bytes.len(),
        authenticated_root,
    ))
}

/// Wraps an operator RPC request in `NodeRpcRequest::WithAdminToken` using the node's
/// `<data_dir>/admin.cookie` secret.
pub fn wrap_admin_rpc(node_addr: SocketAddr, inner: NodeRpcRequest) -> io::Result<NodeRpcRequest> {
    let token = xcr_sdk::resolve_admin_token_for_node(node_addr).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing admin.cookie for local node (set --admin-cookie <path> or XCR_ADMIN_COOKIE)",
        )
    })?;
    Ok(NodeRpcRequest::WithAdminToken {
        token,
        inner: Box::new(inner),
    })
}

/// Sends a graceful `ShutdownDaemon` RPC command to `node_addr`.
pub fn cli_shutdown_daemon(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let req = wrap_admin_rpc(node_addr, NodeRpcRequest::ShutdownDaemon)?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Queries a validator via `InspectQuery` and cryptographically verifies any returned `<256B`
/// Merkle `StateInclusionProof`.
pub fn cli_inspect_query(
    node_addr: SocketAddr,
    query: &str,
) -> io::Result<(NodeRpcResponse, bool)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: query.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let merkle_ok = inspect_response_merkle_verified(&resp);
    Ok((resp, merkle_ok))
}

fn inspect_response_merkle_verified(resp: &NodeRpcResponse) -> bool {
    match resp {
        NodeRpcResponse::InspectResult {
            kind: 1,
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
        } => {
            *authenticated_root != Hash32::ZERO
                && verify_account_inclusion_proof(
                    inclusion_proof_bytes,
                    &StateLeaf {
                        address: *address,
                        public_key: *public_key,
                        balance: *balance,
                        nonce: *nonce,
                        daily_limit: *daily_limit,
                        daily_spent: *daily_spent,
                        current_day: *current_day,
                        last_touched_epoch: *last_touched_epoch,
                        key_record_commitment: *key_record_commitment,
                    },
                    authenticated_root,
                )
        }
        // `kind: 2` reports a finalized transaction summary without a Merkle inclusion branch.
        NodeRpcResponse::InspectResult { kind: 2, .. } => false,
        _ => false,
    }
}

pub fn cli_supply_check(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetSupplyAndContractsSummary,
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Unlocks Mainnet `Epoch 0` on a local loopback `--mainnet` standby peer once the first
/// post-`2027-01-01T00:00:00Z` Bitcoin block hash (`64` hex chars) has been observed.
pub fn cli_unlock_mainnet_genesis(
    btc_block_hash_hex: &str,
    _public_headline: &str,
    _node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let clean_hex = btc_block_hash_hex.trim().to_ascii_lowercase();
    if clean_hex.len() != 64 || !clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bitcoin block hash must be 64 hexadecimal characters",
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UnlockMainnetGenesis RPC (tag 7) was replaced by UnlockGenesisWithHeaders (tag 190); use unlock_genesis_with_headers",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_file::load_wallet_seed;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::EpochId;
    use xcr_state::AuthenticatedStateTree;

    #[test]
    fn inspect_kind_2_is_unverified_and_light_proof_enforces_pinned_non_zero_root() {
        let tx_inspect = NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex: "aa".repeat(32),
            address: Address::default(),
            balance: Amount::ZERO,
            nonce: 0,
            daily_limit: Amount::ZERO,
            daily_spent: Amount::ZERO,
            current_day: 0,
            key_record_commitment: Hash32::ZERO,
            public_key: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32::ZERO,
            },
            last_touched_epoch: EpochId(0),
            epoch: EpochId(1),
            authenticated_root: Hash32::from_bytes([0x11; 32]),
            inclusion_proof_bytes: Vec::new(),
        };
        assert!(!inspect_response_merkle_verified(&tx_inspect));

        let addr = Address::from_bytes([0x42; 32]);
        let leaf = StateLeaf {
            address: addr,
            public_key: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([0x77; 32]),
            },
            balance: Amount::from_credits(25).unwrap(),
            nonce: 3,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(19),
            key_record_commitment: Hash32::ZERO,
        };
        let tree = AuthenticatedStateTree::build(vec![leaf]);
        let (_, branch) = tree.prove(&addr).unwrap();
        let good_resp = NodeRpcResponse::LightAccountProof {
            found: true,
            authenticated_root: tree.root(),
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            key_record_commitment: leaf.key_record_commitment,
            public_key: leaf.public_key,
            last_touched_epoch: leaf.last_touched_epoch,
            inclusion_proof_bytes: branch.to_bytes(),
        };

        // Matches trusted root:
        let (_, bal, nonce, _, root) =
            verify_light_account_proof_response(addr, good_resp.clone(), Some(tree.root()))
                .unwrap();
        assert_eq!(bal, leaf.balance);
        assert_eq!(nonce, 3);
        assert_eq!(root, tree.root());

        // Self-consistent rogue tree root != expected trusted root must fail:
        let wrong_expected = Hash32::from_bytes([0x99; 32]);
        assert!(
            verify_light_account_proof_response(addr, good_resp, Some(wrong_expected)).is_err()
        );

        // All-zero authenticated_root must fail:
        let zero_root_resp = NodeRpcResponse::LightAccountProof {
            found: true,
            authenticated_root: Hash32::ZERO,
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            key_record_commitment: leaf.key_record_commitment,
            public_key: leaf.public_key,
            last_touched_epoch: leaf.last_touched_epoch,
            inclusion_proof_bytes: branch.to_bytes(),
        };
        assert!(verify_light_account_proof_response(addr, zero_root_resp, None).is_err());
    }

    #[test]
    fn monotonic_root_pin_blocks_remote_rollback_equivocation_and_disk_tampering() {
        let dir = std::env::temp_dir().join(format!("xcr-rootpin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("client.wallet");
        let seed = [0x44; 32];

        let loopback: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let remote_pub_a: SocketAddr = "198.51.100.10:9400".parse().unwrap(); // documentation IP -> "lan"
        let remote_wan_1: SocketAddr = "8.8.8.8:9400".parse().unwrap(); // public IP -> "public"
        let remote_wan_2: SocketAddr = "1.1.1.1:9400".parse().unwrap(); // public IP -> "public"

        assert_eq!(node_ip_class(loopback), None);
        assert_eq!(node_ip_class(remote_pub_a), Some("lan"));
        assert_eq!(node_ip_class(remote_wan_1), Some("public"));

        let r5 = Hash32::from_bytes([0x51; 32]);
        let r5_forged = Hash32::from_bytes([0x52; 32]);
        let r6 = Hash32::from_bytes([0x61; 32]);

        // Loopback never writes a rootpin:
        enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            loopback,
            EpochId(10),
            r5,
        )
        .unwrap();
        assert!(!root_pin_path(&wallet_path).exists());

        // First observation on public WAN at epoch 5 pins (5, r5):
        enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_1,
            EpochId(5),
            r5,
        )
        .unwrap();
        assert!(root_pin_path(&wallet_path).exists());

        // Same epoch & same root from another public WAN peer succeeds:
        enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_2,
            EpochId(5),
            r5,
        )
        .unwrap();

        // Equivocation at same epoch (5, r5_forged != r5) is rejected!
        let eq_err = enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_2,
            EpochId(5),
            r5_forged,
        )
        .unwrap_err();
        assert!(eq_err.to_string().contains("equivocated state_root"));

        // Rollback to epoch 4 is rejected!
        let rb_err = enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_2,
            EpochId(4),
            r5,
        )
        .unwrap_err();
        assert!(rb_err.to_string().contains("rolled back epoch"));

        // Forward advance to epoch 6 updates the pin:
        enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_1,
            EpochId(6),
            r6,
        )
        .unwrap();
        assert!(
            enforce_monotonic_root_pin(
                &wallet_path,
                &seed,
                NetworkProfile::Mainnet,
                remote_wan_2,
                EpochId(5),
                r5,
            )
            .is_err()
        );

        // Tampering with `<wallet>.rootpin` on disk fails AEAD tag check:
        let pin_file = root_pin_path(&wallet_path);
        let mut raw = fs::read(&pin_file).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&pin_file, &raw).unwrap();
        let tamper_err = enforce_monotonic_root_pin(
            &wallet_path,
            &seed,
            NetworkProfile::Mainnet,
            remote_wan_1,
            EpochId(7),
            Hash32::from_bytes([0x71; 32]),
        )
        .unwrap_err();
        assert!(tamper_err.to_string().contains("AEAD"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_light_balance_detects_status_root_mismatch_and_corroborates_witnesses() {
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!("xcr-light-corr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet = WalletFile::new(dir.join("light.wallet"));
        crate::save_wallet_seed(&wallet, &[0x35; 32]).unwrap();
        let wallet_seed = load_wallet_seed(&wallet).unwrap();
        let addr = xcr_sdk::account_keypair(&wallet_seed).address();

        let honest_leaf = StateLeaf {
            address: addr,
            public_key: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32::ZERO,
            },
            balance: Amount::from_credits(42).unwrap(),
            nonce: 2,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(0),
            key_record_commitment: Hash32::ZERO,
        };
        let honest_tree = AuthenticatedStateTree::build(vec![honest_leaf]);
        let (_, honest_branch) = honest_tree.prove(&addr).unwrap();
        let honest_root = honest_tree.root();

        let rogue_leaf = StateLeaf {
            balance: Amount::from_credits(999).unwrap(),
            ..honest_leaf
        };
        let rogue_tree = AuthenticatedStateTree::build(vec![rogue_leaf]);
        let (_, rogue_branch) = rogue_tree.prove(&addr).unwrap();
        let rogue_root = rogue_tree.root();

        // 1. Rogue node returning honest `status_root` in `GetStatus` but a self-consistent
        // `rogue_root` in `GetLightAccountProof` must be caught by `cli_verify_light_balance`:
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop_rogue = Arc::new(AtomicBool::new(false));
        let stop_rogue_srv = Arc::clone(&stop_rogue);
        let mut rogue_ep =
            DatagramEndpoint::bind_loopback(0xa201, Duration::from_millis(200)).unwrap();
        let rogue_addr = rogue_ep.local_addr();
        let rogue_proof_bytes = rogue_branch.to_bytes();
        let rogue_handle = thread::spawn(move || {
            while !stop_rogue_srv.load(Ordering::SeqCst) {
                let Ok((src, pkt)) = rogue_ep.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(3),
                        circulating_supply: Amount::from_credits(5_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 10,
                        state_root: honest_root,
                        validator_address: Address::from_bytes([0x01; 32]),
                    },
                    NodeRpcRequest::GetLightAccountProof { .. } => {
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: rogue_root,
                            balance: rogue_leaf.balance,
                            nonce: rogue_leaf.nonce,
                            daily_limit: rogue_leaf.daily_limit,
                            daily_spent: rogue_leaf.daily_spent,
                            current_day: rogue_leaf.current_day,
                            key_record_commitment: Hash32::ZERO,
                            public_key: rogue_leaf.public_key,
                            last_touched_epoch: rogue_leaf.last_touched_epoch,
                            inclusion_proof_bytes: rogue_proof_bytes.clone(),
                        }
                    }
                    other => panic!("unexpected req: {other:?}"),
                };
                let _ = rogue_ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let mismatch_err = cli_verify_light_balance(&wallet, rogue_addr).unwrap_err();
        assert!(mismatch_err.to_string().contains("authenticated_root"));
        stop_rogue.store(true, Ordering::SeqCst);
        rogue_handle.join().unwrap();

        // 2. Witness corroboration succeeds when witnesses agree on `honest_root`, and fails when
        // any witness at the same epoch reports a conflicting root:
        let stop_corr = Arc::new(AtomicBool::new(false));
        let mut primary_ep =
            DatagramEndpoint::bind_loopback(0xa202, Duration::from_millis(200)).unwrap();
        let primary_addr = primary_ep.local_addr();
        let mut witness_ok_ep =
            DatagramEndpoint::bind_loopback(0xa203, Duration::from_millis(200)).unwrap();
        let witness_ok_addr = witness_ok_ep.local_addr();
        let mut witness_bad_ep =
            DatagramEndpoint::bind_loopback(0xa204, Duration::from_millis(200)).unwrap();
        let witness_bad_addr = witness_bad_ep.local_addr();

        let honest_proof_bytes = honest_branch.to_bytes();
        let sc1 = Arc::clone(&stop_corr);
        let p_thread = thread::spawn(move || {
            while !sc1.load(Ordering::SeqCst) {
                let Ok((src, pkt)) = primary_ep.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(8),
                        circulating_supply: Amount::from_credits(5_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 20,
                        state_root: honest_root,
                        validator_address: Address::from_bytes([0x02; 32]),
                    },
                    NodeRpcRequest::GetLightAccountProof { .. } => {
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: honest_root,
                            balance: honest_leaf.balance,
                            nonce: honest_leaf.nonce,
                            daily_limit: honest_leaf.daily_limit,
                            daily_spent: honest_leaf.daily_spent,
                            current_day: honest_leaf.current_day,
                            key_record_commitment: Hash32::ZERO,
                            public_key: honest_leaf.public_key,
                            last_touched_epoch: honest_leaf.last_touched_epoch,
                            inclusion_proof_bytes: honest_proof_bytes.clone(),
                        }
                    }
                    other => panic!("unexpected primary req: {other:?}"),
                };
                let _ =
                    primary_ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let sc2 = Arc::clone(&stop_corr);
        let w_ok_thread = thread::spawn(move || {
            while !sc2.load(Ordering::SeqCst) {
                let Ok((src, pkt)) = witness_ok_ep.recv_packet() else {
                    continue;
                };
                let _ = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = NodeRpcResponse::Status {
                    epoch: EpochId(8),
                    circulating_supply: Amount::from_credits(5_000).unwrap(),
                    total_burned: Amount::ZERO,
                    finalized_tx_count: 20,
                    state_root: honest_root,
                    validator_address: Address::from_bytes([0x03; 32]),
                };
                let _ =
                    witness_ok_ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let sc3 = Arc::clone(&stop_corr);
        let w_bad_thread = thread::spawn(move || {
            while !sc3.load(Ordering::SeqCst) {
                if let Ok((src, pkt)) = witness_bad_ep.recv_packet() {
                    let _ = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                    let resp = NodeRpcResponse::Status {
                        epoch: EpochId(8),
                        circulating_supply: Amount::from_credits(5_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 20,
                        state_root: rogue_root,
                        validator_address: Address::from_bytes([0x04; 32]),
                    };
                    let _ = witness_bad_ep.send_1rtt_raw(
                        src,
                        ChannelTag::ClientRpcResponse,
                        &resp.encode(),
                    );
                }
            }
        });

        let (got_addr, got_bal, got_nonce, _, got_root) =
            cli_verify_light_balance_corroborated(&wallet, primary_addr, &[witness_ok_addr])
                .unwrap();
        assert_eq!(got_addr, addr);
        assert_eq!(got_bal, honest_leaf.balance);
        assert_eq!(got_nonce, 2);
        assert_eq!(got_root, honest_root);

        // Adding a conflicting witness at the same epoch causes immediate rejection:
        let corr_err = cli_verify_light_balance_corroborated(
            &wallet,
            primary_addr,
            &[witness_ok_addr, witness_bad_addr],
        )
        .unwrap_err();
        assert!(corr_err.to_string().contains("disagreed on state_root"));

        stop_corr.store(true, Ordering::SeqCst);
        p_thread.join().unwrap();
        w_ok_thread.join().unwrap();
        w_bad_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recursive_checkpoint_rpc_round_trips_and_rejects_forged_suite_or_payload() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let mut ep = DatagramEndpoint::bind_loopback(0xc503, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetRecursiveCheckpoint {
                        from_epoch,
                        to_epoch,
                    } => {
                        if from_epoch == 999 {
                            NodeRpcResponse::RecursiveCheckpoint {
                                found: true,
                                proof_suite_id: 0x01, // non-0x04 suite MUST be rejected!
                                from_epoch,
                                to_epoch: to_epoch.unwrap_or(1_000),
                                state_root: Hash32::from_bytes([0xaa; 32]),
                                committee_root: Hash32::from_bytes([0xbb; 32]),
                                checkpoint_bytes: vec![0x01; 64],
                            }
                        } else {
                            NodeRpcResponse::RecursiveCheckpoint {
                                found: true,
                                proof_suite_id: xcr_sdk::PROOF_SUITE_RECURSIVE_STARK,
                                from_epoch,
                                to_epoch: to_epoch.unwrap_or(525_600_000),
                                state_root: Hash32::from_bytes([0xaa; 32]),
                                committee_root: Hash32::from_bytes([0xbb; 32]),
                                checkpoint_bytes: vec![0xde; 64],
                            }
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let ok = fetch_recursive_checkpoint(node_addr, 0, Some(525_600_000)).unwrap();
        assert!(ok.found);
        assert_eq!(ok.proof_suite_id, xcr_sdk::PROOF_SUITE_RECURSIVE_STARK);
        assert_eq!(ok.to_epoch, 525_600_000);

        // Non-0x04 suite is rejected immediately on wire decode.
        let bad_suite = fetch_recursive_checkpoint(node_addr, 999, None).unwrap_err();
        assert_eq!(bad_suite.kind(), io::ErrorKind::InvalidData);

        // Malformed/forged Suite-0x04 bytes are rejected by MobileLightClient verifier without
        // mutating the anchored client state.
        let mut client = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            EpochId(0),
            Hash32::from_bytes([0x11; 32]),
            Hash32::from_bytes([0x22; 32]),
            1,
        )
        .expect("valid anchor");
        let sync_err =
            sync_light_client_via_recursive_checkpoint(&mut client, node_addr, Some(525_600_000))
                .unwrap_err();
        assert_eq!(sync_err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(client.verifier().latest_epoch, EpochId(0));
        assert_eq!(
            client.verifier().latest_state_root,
            Hash32::from_bytes([0x11; 32])
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn fee_market_rpc_roundtrips_and_read_only_rootpin_check_never_bricks_on_max_epoch() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        // 1. `16 H-01`: read-only `check_monotonic_root_pin_at` against a non-existent `.rootpin`
        //    with remote `EpochId(u64::MAX)` MUST NOT write `<wallet>.rootpin` to disk!
        let dir = std::env::temp_dir().join(format!(
            "xcr_h01_nopersist_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let pin_path = dir.join("wallet.rootpin");
        let wan: SocketAddr = "8.8.8.8:9400".parse().unwrap();
        check_monotonic_root_pin_at(
            &pin_path,
            &[0x33; 32],
            NetworkProfile::Mainnet,
            wan,
            EpochId(u64::MAX),
            Hash32::from_bytes([0xaa; 32]),
        )
        .unwrap();
        assert!(
            !pin_path.exists(),
            "read-only check must NEVER persist unverified remote EpochId(u64::MAX) to disk"
        );

        // 2. `GetFeeMarket` RPC round-trips all lane floors cleanly.
        let mut ep = DatagramEndpoint::bind_loopback(0xc504, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetFeeMarket => NodeRpcResponse::FeeMarketInfo {
                        epoch: EpochId(77),
                        elastic_active: true,
                        fast_pay_min_fee_bits: 12_000_000,
                        contract_min_fee_bits: 25_000_000,
                        pool_min_fee_bits: 15_000_000,
                    },
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let snap = cli_get_fee_market(node_addr).unwrap();
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(snap.epoch, EpochId(77));
        assert!(snap.elastic_active);
        assert_eq!(snap.base_fee, Amount::from_bits(12_000_000));
        assert_eq!(snap.fast_pay_min_fee, Amount::from_bits(12_000_000));
        assert_eq!(snap.contract_min_fee, Amount::from_bits(25_000_000));
        assert_eq!(snap.pool_min_fee, Amount::from_bits(15_000_000));
    }

    #[test]
    fn uncertified_get_status_u64_max_epoch_never_mutates_rootpin() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_ifr05_rootpin_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("victim.wallet"));
        crate::wallet_file::save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let net_seed = load_wallet_seed(&wallet).unwrap();
        let kp = xcr_sdk::account_keypair(&net_seed);
        let addr = kp.address();
        let leaf = StateLeaf {
            address: addr,
            public_key: kp.public_key(),
            balance: Amount::from_credits(50).unwrap(),
            nonce: 2,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(u64::MAX),
            key_record_commitment: Hash32::ZERO,
        };
        let tree = AuthenticatedStateTree::build(vec![leaf]);
        let (_, branch) = tree.prove(&addr).unwrap();
        let forged_root = tree.root();
        let branch_bytes = branch.to_bytes();

        // Pre-seed a certified pin at epoch 100 and verify an adversarial uncertified node
        // returning `EpochId(u64::MAX)` cannot overwrite or mutate `<wallet>.rootpin`!
        let pin_path = root_pin_path(wallet.path());
        let remote_peer: SocketAddr = "8.8.8.8:9400".parse().unwrap();
        let certified_root = Hash32::from_bytes([0x12; 32]);
        enforce_monotonic_root_pin_at(
            &pin_path,
            &net_seed,
            cli_network(),
            remote_peer,
            EpochId(100),
            certified_root,
        )
        .unwrap();
        let pin_before = fs::read(&pin_path).unwrap();

        let mut ep = DatagramEndpoint::bind_loopback(0xc591, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(u64::MAX),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: forged_root,
                        validator_address: Address::from_bytes([0x01; 32]),
                    },
                    NodeRpcRequest::GetLightAccountProof { address } => {
                        assert_eq!(address, addr);
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: forged_root,
                            balance: leaf.balance,
                            nonce: leaf.nonce,
                            daily_limit: leaf.daily_limit,
                            daily_spent: leaf.daily_spent,
                            current_day: leaf.current_day,
                            key_record_commitment: leaf.key_record_commitment,
                            public_key: leaf.public_key,
                            last_touched_epoch: leaf.last_touched_epoch,
                            inclusion_proof_bytes: branch_bytes.clone(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let verified = cli_verify_light_balance(&wallet, node_addr).unwrap();
        assert_eq!(verified.0, addr);
        assert_eq!(verified.4, forged_root);
        let pin_after = fs::read(&pin_path).unwrap();
        assert_eq!(
            pin_before, pin_after,
            "IFR-05: uncertified GetStatus(EpochId(u64::MAX)) MUST NOT mutate <wallet>.rootpin"
        );

        // Fresh wallet with no `.rootpin` also stays untouched by uncertified `cli_verify_light_balance`.
        let fresh_wallet = WalletFile::new(dir.join("fresh.wallet"));
        crate::wallet_file::save_wallet_seed(&fresh_wallet, &xcr_sdk::new_master_seed()).unwrap();
        let fresh_pin = root_pin_path(fresh_wallet.path());
        assert!(!fresh_pin.exists());
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpcs_235_236_238_239_240_roundtrip_cleanly() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_rpcs_235_240_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cookie_path = dir.join("admin.cookie");
        let cookie_secret = [0x4du8; 32];
        xcr_sdk::owner_only::write_owner_only_file(
            &cookie_path,
            xcr_sdk::hex_encode(&cookie_secret).as_bytes(),
        )
        .unwrap();
        xcr_sdk::set_explicit_admin_cookie_path(Some(cookie_path));

        let mut ep = DatagramEndpoint::bind_loopback(0xc592, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let expected_nf = Hash32::from_bytes([0xee; 32]);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetWorkCreditRate => NodeRpcResponse::WorkCreditRate {
                        epoch: EpochId(99),
                        work_per_credit_micros_ema: 1_250_000,
                        last_verified_work: 8_192,
                        last_distributed_bits: 42_000_000_000_000,
                    },
                    NodeRpcRequest::GetStateCommitment => NodeRpcResponse::StateCommitmentInfo {
                        epoch: EpochId(99),
                        commitment_bytes: vec![0xca, 0xfe, 0xba, 0xbe],
                    },
                    NodeRpcRequest::GetTransportLocators { .. } => {
                        NodeRpcResponse::TransportLocators {
                            records: vec![vec![1, 2, 3], vec![4, 5, 6]],
                        }
                    }
                    NodeRpcRequest::WithAdminToken { token, inner } => {
                        assert_eq!(token, cookie_secret);
                        match *inner {
                            NodeRpcRequest::SubmitLocalityBridgeCommit {
                                source_zone_id: 1,
                                target_zone_id: 2,
                                ..
                            } => NodeRpcResponse::LocalityBridgeStatus {
                                accepted: true,
                                nullifier: expected_nf,
                                pending_outbox: 1,
                                delivered_count: 4,
                                message: "queued".into(),
                            },
                            other => panic!("unexpected admin RPC: {other:?}"),
                        }
                    }
                    NodeRpcRequest::GetLocalityBridgeStatus { nullifier } => {
                        assert_eq!(nullifier, expected_nf);
                        NodeRpcResponse::LocalityBridgeStatus {
                            accepted: true,
                            nullifier,
                            pending_outbox: 0,
                            delivered_count: 5,
                            message: "delivered".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let wcr = cli_get_work_credit_rate(node_addr).unwrap();
        assert_eq!(wcr.epoch, EpochId(99));
        assert_eq!(wcr.work_per_credit_micros_ema, 1_250_000);
        assert_eq!(wcr.last_verified_work, 8_192);
        assert_eq!(wcr.last_distributed, Amount::from_bits(42_000_000_000_000));

        let sc = cli_get_state_commitment(node_addr).unwrap();
        assert_eq!(sc.epoch, EpochId(99));
        assert_eq!(sc.commitment_bytes, vec![0xca, 0xfe, 0xba, 0xbe]);

        let locs = cli_get_transport_locators(None, node_addr).unwrap();
        assert_eq!(locs, vec![vec![1, 2, 3], vec![4, 5, 6]]);

        let sub = cli_submit_locality_bridge_commit(
            1,
            2,
            EpochId(99),
            Amount::from_credits(10).unwrap(),
            Amount::from_credits(10).unwrap(),
            Hash32::from_bytes([0x11; 32]),
            vec![0x77; 16],
            node_addr,
        )
        .unwrap();
        assert!(sub.accepted);
        assert_eq!(sub.nullifier, expected_nf);
        assert_eq!(sub.pending_outbox, 1);

        let st = cli_get_locality_bridge_status(expected_nf, node_addr).unwrap();
        assert!(st.accepted);
        assert_eq!(st.delivered_count, 5);

        xcr_sdk::set_explicit_admin_cookie_path(None);
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn da_c4_tg01_certified_light_balance_verifies_xrp3_supply_and_rejects_tampering() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::{LedgerState, WalRecord};

        let dir = std::env::temp_dir().join(format!(
            "xcr_da_c4_tg01_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("certified.wallet"));
        crate::wallet_file::save_wallet_seed(&wallet, &[0x3Au8; 32]).unwrap();
        let net_seed = load_wallet_seed(&wallet).unwrap();
        let kp = xcr_sdk::account_keypair(&net_seed);
        let addr = kp.address();
        let epoch = EpochId(15);
        let real_supply = Amount::from_credits(1_000).unwrap();
        let bal = Amount::from_credits(420).unwrap();

        let mut ledger = LedgerState::default();
        ledger.latest_epoch = epoch;
        ledger.circulating_supply = real_supply;
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: AccountState::new(bal, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        let good_root = ledger.state_merkle_root();
        let (good_leaf, good_proof) = ledger.prove_account(&addr).expect("XRP3 proof");
        let good_wire = good_proof.to_bytes();

        let mut tampered_proof = good_proof.clone();
        tampered_proof.circulating_supply_bits = real_supply.bits() + 7;
        let tampered_wire = tampered_proof.to_bytes();

        let legacy_tree = AuthenticatedStateTree::build(vec![good_leaf]);
        let legacy_root = legacy_tree.root();
        let (_, legacy_branch) = legacy_tree.prove(&addr).unwrap();
        let legacy_wire = legacy_branch.to_bytes();

        let over_ceiling = xcr_sdk::MobileLightClient::emission_ceiling_at(epoch)
            .checked_add(Amount::from_bits(1))
            .unwrap();
        let mut over_ledger = LedgerState::default();
        over_ledger.latest_epoch = epoch;
        over_ledger.circulating_supply = over_ceiling;
        over_ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: AccountState::new(bal, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        let over_root = over_ledger.state_merkle_root();
        let (over_leaf, over_proof) = over_ledger.prove_account(&addr).unwrap();
        let over_wire = over_proof.to_bytes();

        // mode 0 = tampered XRP3 circulating_supply_bits
        // mode 1 = legacy XSP2 proof without committed supply
        // mode 2 = over-emission-ceiling self-consistent XRP3
        // mode 3 = real Merkle-committed XRP3 proof
        let mode = Arc::new(AtomicU8::new(0));
        let mode_bg = Arc::clone(&mode);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let mut ep = DatagramEndpoint::bind_loopback(0xc593, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let cur = mode_bg.load(Ordering::SeqCst);
                let resp = match req {
                    NodeRpcRequest::GetRecursiveCheckpoint { .. } => {
                        NodeRpcResponse::RecursiveCheckpoint {
                            found: false,
                            proof_suite_id: 0,
                            from_epoch: 0,
                            to_epoch: 0,
                            state_root: Hash32::ZERO,
                            committee_root: Hash32::ZERO,
                            checkpoint_bytes: Vec::new(),
                        }
                    }
                    NodeRpcRequest::GetLightAccountProof { address } => {
                        assert_eq!(address, addr);
                        let (root, leaf, wire) = match cur {
                            0 => (good_root, good_leaf, tampered_wire.clone()),
                            1 => (legacy_root, good_leaf, legacy_wire.clone()),
                            2 => (over_root, over_leaf, over_wire.clone()),
                            _ => (good_root, good_leaf, good_wire.clone()),
                        };
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: root,
                            balance: leaf.balance,
                            nonce: leaf.nonce,
                            daily_limit: leaf.daily_limit,
                            daily_spent: leaf.daily_spent,
                            current_day: leaf.current_day,
                            key_record_commitment: leaf.key_record_commitment,
                            public_key: leaf.public_key,
                            last_touched_epoch: leaf.last_touched_epoch,
                            inclusion_proof_bytes: wire,
                        }
                    }
                    other => panic!("unexpected RPC in da_c4_tg01 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let pin_path = root_pin_path(wallet.path());

        // 0. Tampered circulating_supply_bits in XRP3 MUST fail closed & NOT create rootpin:
        mode.store(0, Ordering::SeqCst);
        let mut lc_tampered = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            good_root,
            Hash32::from_bytes([0x88; 32]),
            1,
        )
        .unwrap();
        let err_tamper = cli_verify_light_balance_certified(&wallet, node_addr, &mut lc_tampered)
            .expect_err("tampered XRP3 circulating_supply_bits must be rejected");
        assert!(
            err_tamper.to_string().contains("RadixAccountProof"),
            "err_tamper={err_tamper}"
        );
        assert_eq!(lc_tampered.circulating_supply, Amount::ZERO);
        assert!(!pin_path.exists());

        // 1. Legacy XSP2 proof without committed supply MUST fail on Suite-0x04 client:
        mode.store(1, Ordering::SeqCst);
        let mut lc_legacy = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            legacy_root,
            Hash32::from_bytes([0x88; 32]),
            1,
        )
        .unwrap();
        let err_legacy = cli_verify_light_balance_certified(&wallet, node_addr, &mut lc_legacy)
            .expect_err("legacy XSP2 proof without XRP3 supply must be rejected");
        assert!(
            err_legacy.to_string().contains("XRP3"),
            "err_legacy={err_legacy}"
        );
        assert!(!pin_path.exists());

        // 2. Over-ceiling XRP3 circulating_supply MUST fail closed:
        mode.store(2, Ordering::SeqCst);
        let mut lc_over = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            over_root,
            Hash32::from_bytes([0x88; 32]),
            1,
        )
        .unwrap();
        let err_over = cli_verify_light_balance_certified(&wallet, node_addr, &mut lc_over)
            .expect_err("over-ceiling XRP3 supply must be rejected");
        assert!(
            err_over.to_string().contains("emission_ceiling_at"),
            "err_over={err_over}"
        );
        assert!(!pin_path.exists());

        // 3. Valid Merkle-committed XRP3 succeeds, sets circulating_supply, and pins root:
        mode.store(3, Ordering::SeqCst);
        let mut lc_good = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            good_root,
            Hash32::from_bytes([0x88; 32]),
            1,
        )
        .unwrap();
        let (v_addr, v_bal, v_nonce, _, v_root) =
            cli_verify_light_balance_certified(&wallet, node_addr, &mut lc_good)
                .expect("valid Merkle-committed XRP3 proof must verify");
        assert_eq!(v_addr, addr);
        assert_eq!(v_bal, bal);
        assert_eq!(v_nonce, 0);
        assert_eq!(v_root, good_root);
        assert_eq!(lc_good.circulating_supply, real_supply);
        // Loopback nodes intentionally skip `<wallet>.rootpin` so ephemeral local dev nodes can
        // restart; verify WAN peer pinning persists and enforces monotonicity on the same wallet:
        assert!(!pin_path.exists());
        let wan_peer: SocketAddr = "203.0.113.42:9400".parse().unwrap();
        enforce_monotonic_root_pin_at(
            &pin_path,
            &net_seed,
            cli_network(),
            wan_peer,
            epoch,
            good_root,
        )
        .unwrap();
        assert!(pin_path.exists(), "certified WAN peer must persist rootpin");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
