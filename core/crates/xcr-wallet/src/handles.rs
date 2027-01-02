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

//! On-chain @name.xcr handles: registering, transferring, releasing and resolving.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, cli_get_status, rpc_call};
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::{cli_network, load_wallet_seed_with_role_zeroizing, network_file_name};
use xcr_consensus::NetworkProfile;
use xcr_contracts::handles::{
    DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS, handle_registration_fee_at, handle_release_digest,
    handle_transfer_digest, sign_handle_register_with_keypair_and_fee,
};
use xcr_contracts::keys::sign_self_contained;
use xcr_crypto::{Keypair, StealthMetaAddress};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{format_xcr_handle, normalize_xcr_handle};

fn launch_dutch_epochs_for_active_network() -> u64 {
    match cli_network() {
        NetworkProfile::LocalDevnet => 0,
        NetworkProfile::TestnetBeta | NetworkProfile::Mainnet => DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
    }
}

fn query_live_epoch_for_handle_fee(node_addr: SocketAddr) -> io::Result<u64> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status { epoch, .. } | NodeRpcResponse::NetworkTelemetry { epoch, .. } => {
            Ok(epoch.0)
        }
        NodeRpcResponse::Error(msg) => Err(io::Error::other(msg)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus reply while computing handle fee: {other:?}"),
        )),
    }
}

fn register_handle_with_keypair_and_fee_inner(
    owner: Address,
    owner_kp: &mut Keypair,
    stealth_uri: String,
    raw_handle: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let salt = xcr_crypto::custody_codecs::random_handle_register_salt();
    let (norm, actor, pk, signed_fee, tx_id, signature_bytes) =
        sign_handle_register_with_keypair_and_fee(
            &crate::cli_chain(),
            owner,
            owner_kp,
            raw_handle,
            &stealth_uri,
            fee,
            salt,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm.clone(),
            actor,
            actor_pubkey: pk,
            target_owner: actor,
            stealth_uri,
            fee: signed_fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm), resp))
}

/// Registers `raw_handle` on-chain for `wallet_path`, automatically honoring rotated account
/// bindings (`C-30b`) and the active network's Launch-Month 50× Dutch-auction decay fee schedule
/// (`20 HIGH-11`).
pub fn cli_register_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    cli_register_handle_with_active_count(wallet_path, raw_handle, 0, node_addr)
}

/// Registers `raw_handle` on-chain for `wallet_path` using the live node epoch and explicit
/// `active_handle_count` (supporting >100k namespace density tiers as well as Launch-Month 50×
/// Dutch decay, `20 HIGH-11`).
pub fn cli_register_handle_with_active_count(
    wallet_path: &WalletFile,
    raw_handle: &str,
    active_handle_count: usize,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    if normalize_xcr_handle(raw_handle).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)",
        ));
    }
    let launch_dutch = launch_dutch_epochs_for_active_network();
    let current_epoch = if launch_dutch > 0 {
        query_live_epoch_for_handle_fee(node_addr)?
    } else {
        0
    };
    cli_register_handle_at_epoch(
        wallet_path,
        raw_handle,
        current_epoch,
        active_handle_count,
        node_addr,
    )
}

/// Registers `raw_handle` on-chain at an explicit `(current_epoch, active_handle_count)` fee
/// quote (`20 HIGH-11`, `C-30b`).
pub fn cli_register_handle_at_epoch(
    wallet_path: &WalletFile,
    raw_handle: &str,
    current_epoch: u64,
    active_handle_count: usize,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let launch_dutch = launch_dutch_epochs_for_active_network();
    let fee =
        handle_registration_fee_at(raw_handle, current_epoch, launch_dutch, active_handle_count)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)",
                )
            })?;
    cli_register_handle_with_fee(wallet_path, raw_handle, fee, node_addr)
}

/// Registers `raw_handle` on-chain with an explicit consensus `fee` (`20 HIGH-11`, `C-30b`).
pub fn cli_register_handle_with_fee(
    wallet_path: &WalletFile,
    raw_handle: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (owner, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let stealth_uri = xcr_sdk::stealth_keypair(seed.as_bytes())
        .meta_address()
        .to_uri();
    register_handle_with_keypair_and_fee_inner(
        owner,
        &mut kp,
        stealth_uri,
        raw_handle,
        fee,
        node_addr,
    )
}

/// In-memory seed variant of [`cli_register_handle`], applying the active network's Launch-Month
/// Dutch decay fee schedule (`20 HIGH-11`).
pub fn cli_register_handle_with_seed(
    seed: &[u8; 32],
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    if normalize_xcr_handle(raw_handle).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)",
        ));
    }
    let launch_dutch = launch_dutch_epochs_for_active_network();
    let current_epoch = if launch_dutch > 0 {
        query_live_epoch_for_handle_fee(node_addr)?
    } else {
        0
    };
    cli_register_handle_with_seed_at_epoch(
        seed,
        raw_handle,
        current_epoch,
        launch_dutch,
        0,
        node_addr,
    )
}

/// In-memory seed handle registration with explicit `(current_epoch, launch_dutch_epochs,
/// active_handle_count)` (`20 HIGH-11`).
pub fn cli_register_handle_with_seed_at_epoch(
    seed: &[u8; 32],
    raw_handle: &str,
    current_epoch: u64,
    launch_dutch_epochs: u64,
    active_handle_count: usize,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let fee = handle_registration_fee_at(
        raw_handle,
        current_epoch,
        launch_dutch_epochs,
        active_handle_count,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)",
        )
    })?;
    let (owner, mut kp) = crate::helpers::active_account_for_seed(seed);
    let stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    register_handle_with_keypair_and_fee_inner(
        owner,
        &mut kp,
        stealth_uri,
        raw_handle,
        fee,
        node_addr,
    )
}

pub fn cli_transfer_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    new_owner_str: &str,
    new_stealth_uri: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let trimmed_uri = new_stealth_uri.trim();
    if StealthMetaAddress::from_uri(trimmed_uri).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "new stealth URI is not a valid address/private:... stealth meta-address",
        ));
    }
    if trimmed_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stealth URI exceeds STEALTH_URI_MAX_LEN",
        ));
    }
    let norm = normalize_xcr_handle(raw_handle)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid handle name"))?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let wallet_opt = (!role.is_decoy()).then_some(wallet_path.path());
    let (actor, mut kp, _) =
        crate::key_change::active_account_for_wallet(wallet_opt, seed.as_bytes());
    let new_owner = cli_resolve_account_address_for_wallet(wallet_opt, new_owner_str, node_addr)?;
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tx_id = handle_transfer_digest(
                &crate::cli_chain(),
                &norm,
                &actor,
                &new_owner,
                trimmed_uri,
                fee,
                &salt,
            );
            let signature_bytes = sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::RegisterOrTransferHandle {
                is_transfer: true,
                tx_id,
                normalized_name: norm.clone(),
                actor,
                actor_pubkey: kp.public_key(),
                target_owner: new_owner,
                stealth_uri: trimmed_uri.to_owned(),
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Gives `raw_handle` back to the open namespace, paying the base fee. Only its owner can.
pub fn cli_release_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let norm = normalize_xcr_handle(raw_handle)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid handle name"))?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (owner, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let tx_id = handle_release_digest(&crate::cli_chain(), &norm, &owner, fee, &salt);
    let signature_bytes = sign_self_contained(&mut kp, tx_id.as_bytes());
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReleaseHandle {
            tx_id,
            normalized_name: norm,
            owner,
            owner_pubkey: kp.public_key(),
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_resolve_onchain_handle(
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let canon = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", raw_handle.trim()),
        )
    })?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: raw_handle.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    validate_handle_resolution_response(&canon, resp)
}

pub(crate) fn validate_handle_resolution_response(
    expected_canon: &str,
    resp: NodeRpcResponse,
) -> io::Result<NodeRpcResponse> {
    if let NodeRpcResponse::HandleResolution {
        found: true,
        ref normalized_name,
        ref owner,
        ref stealth_uri,
        ..
    } = resp
    {
        if !normalized_name.eq_ignore_ascii_case(expected_canon) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "RPC returned mismatched handle `{normalized_name}` for `{expected_canon}`"
                ),
            ));
        }
        if *owner == Address([0u8; 32]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RPC returned all-zero owner for handle `@{expected_canon}.xcr`"),
            ));
        }
        if StealthMetaAddress::from_uri(stealth_uri).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RPC returned invalid stealth URI for handle `@{expected_canon}.xcr`"),
            ));
        }
    }
    Ok(resp)
}

/// Trust-On-First-Use (`TOFU`) pin recorded for an `@handle.xcr` inside `<wallet>.handlepins`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlePinRecord {
    pub network: String,
    pub normalized_name: String,
    pub stealth_meta_id_hex: String,
    pub owner_hex: String,
    pub owner_since_epoch: u64,
}

const HANDLE_PINS_SEG_DOMAIN: &str = "XCR.WALLET.HANDLE_PINS.SEG.V1";

/// Maximum in-memory TOFU handle pins retained in `SEED_HANDLE_PINS` before deterministic LRU
/// eviction (`[S5-H4]`).
pub const MAX_SEED_HANDLE_PINS: usize = 4_096;

/// Returns the `<wallet>.handlepins` sidecar path beside `wallet_path`.
pub fn handle_pins_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".handlepins");
    PathBuf::from(name)
}

/// Returns an isolated owner-only scratch anchor inside `std::env::temp_dir()` for duress
/// decoy sessions keyed by `wallet_path` (`RB2-H5`, `IFR-05`, `HI-30`), matching
/// `SidecarScope::for_role`'s `temp_dir()` invariant so ZERO `.decoy.*` forensic tells EVER
/// appear beside `wallet_path` in the wallet directory!
pub fn decoy_handle_pins_anchor(wallet_path: &Path) -> PathBuf {
    let tag = xcr_crypto::domain_hash(
        "XCR.WALLET.DECOY_HANDLE_PINS_ANCHOR.V1",
        &[wallet_path.to_string_lossy().as_bytes()],
    );
    let short_hash = xcr_sdk::hex_encode(&tag.0[..12]);
    let dir = std::env::temp_dir().join(format!("xcr-session-{short_hash}"));
    if !dir.exists() {
        let _ = xcr_sdk::owner_only::create_owner_only_dir(&dir);
    }
    let stem = wallet_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wallet");
    dir.join(stem)
}

/// Returns the isolated decoy `.handlepins` sidecar path inside `std::env::temp_dir()` so
/// duress decoy sessions NEVER share, disclose, or pollute the real wallet's
/// `<wallet>.handlepins` TOFU pins AND NEVER leave a `.decoy.*` forensic file beside
/// `wallet_path` (`RB2-H5`, `IFR-05`).
pub fn decoy_handle_pins_path(wallet_path: &Path) -> PathBuf {
    handle_pins_path(&decoy_handle_pins_anchor(wallet_path))
}

/// Returns the handle-pin wallet anchor for `(wallet_path, role)`:
/// - Real sessions (`Alone` / `Guarded`) -> `wallet_path` (`<wallet>.handlepins`)
/// - Duress decoy sessions (`Decoy`) -> isolated scratch anchor in `std::env::temp_dir()`
pub fn handle_pins_anchor_for_role(wallet_path: &Path, role: xcr_sdk::SlotRole) -> PathBuf {
    if role.is_decoy() {
        decoy_handle_pins_anchor(wallet_path)
    } else {
        wallet_path.to_path_buf()
    }
}

/// Returns an isolated scratch handle-pin anchor inside `std::env::temp_dir()` for standalone
/// session/limited-key spends that do not unlock a wallet file, preventing cross-wallet TOFU
/// leakage (`DA-C4-04`).
pub(crate) fn session_handle_pins_anchor(session_id: &Hash32) -> PathBuf {
    let tag = xcr_crypto::domain_hash("XCR.WALLET.DECOY_HANDLE_PINS_ANCHOR.V1", &[&session_id.0]);
    let short_hash = xcr_sdk::hex_encode(&tag.0[..12]);
    let dir = std::env::temp_dir().join(format!("xcr-session-{short_hash}"));
    if !dir.exists() {
        let _ = xcr_sdk::owner_only::create_owner_only_dir(&dir);
    }
    dir.join("session")
}

fn open_handle_pins_store(wallet_path: &Path) -> io::Result<xcr_sdk::SegmentedOwnerOnlyStore> {
    let cfg = xcr_sdk::SegmentedStoreConfig {
        domain: HANDLE_PINS_SEG_DOMAIN.to_owned(),
        ..xcr_sdk::SegmentedStoreConfig::default()
    };
    xcr_sdk::SegmentedOwnerOnlyStore::open_with_config(handle_pins_path(wallet_path), cfg)
}

fn parse_handle_pin_line(
    raw_line: &str,
    line_no: usize,
    active_net: &str,
) -> io::Result<Option<HandlePinRecord>> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    let (net, norm, meta_id_hex, owner_hex, epoch_str) = match cols.as_slice() {
        [net, norm, mid, own, ep] => (*net, *norm, *mid, *own, *ep),
        [norm, mid, own, ep] => (active_net, *norm, *mid, *own, *ep),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "malformed <wallet>.handlepins entry on line {}",
                    line_no + 1
                ),
            ));
        }
    };
    let Some(canon) = normalize_xcr_handle(norm) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid handle `{norm}` in <wallet>.handlepins"),
        ));
    };
    if meta_id_hex.len() != 64
        || !meta_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || owner_hex.len() != 64
        || !owner_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hex digest for `@{canon}.xcr` in <wallet>.handlepins"),
        ));
    }
    let owner_since_epoch = epoch_str.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid epoch `{epoch_str}` in <wallet>.handlepins"),
        )
    })?;
    Ok(Some(HandlePinRecord {
        network: net.to_ascii_lowercase(),
        normalized_name: canon,
        stealth_meta_id_hex: meta_id_hex.to_ascii_lowercase(),
        owner_hex: owner_hex.to_ascii_lowercase(),
        owner_since_epoch,
    }))
}

fn format_handle_pin_record(p: &HandlePinRecord) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}",
        p.network, p.normalized_name, p.stealth_meta_id_hex, p.owner_hex, p.owner_since_epoch
    )
}

fn load_legacy_handle_pins(path: &Path) -> io::Result<Vec<HandlePinRecord>> {
    let raw = match xcr_sdk::owner_only::read_owner_only_file(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let text = String::from_utf8(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "<wallet>.handlepins contains invalid UTF-8",
        )
    })?;
    let active_net = network_file_name(cli_network());
    let mut pins = Vec::new();
    for (line_no, raw_line) in text.lines().enumerate() {
        if let Some(rec) = parse_handle_pin_line(raw_line, line_no, active_net)? {
            pins.push(rec);
        }
    }
    Ok(pins)
}

/// Loads all recorded `@handle.xcr` TOFU pins from locked segmented `<wallet>.handlepins`
/// (`SegmentedOwnerOnlyStore`, `[S5-H4]`), falling back transparently to legacy flat TSV files.
pub fn load_handle_pins(wallet_path: &Path) -> io::Result<Vec<HandlePinRecord>> {
    let path = handle_pins_path(wallet_path);
    if xcr_sdk::EncryptedSegmentedLog::has_segments(&path) {
        let store = open_handle_pins_store(wallet_path)?;
        let active_net = network_file_name(cli_network());
        let mut order: Vec<(String, String)> = Vec::new();
        let mut latest: std::collections::HashMap<(String, String), HandlePinRecord> =
            std::collections::HashMap::new();
        for (line_no, item) in store.iter_records()?.enumerate() {
            let rec = item?;
            let line = std::str::from_utf8(&rec.payload).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "<wallet>.handlepins segment contains invalid UTF-8",
                )
            })?;
            if let Some(pin) = parse_handle_pin_line(line, line_no, active_net)? {
                let key = (pin.network.clone(), pin.normalized_name.clone());
                if !latest.contains_key(&key) {
                    order.push(key.clone());
                }
                latest.insert(key, pin);
            }
        }
        return Ok(order
            .into_iter()
            .filter_map(|k| latest.remove(&k))
            .collect());
    }
    load_legacy_handle_pins(&path)
}

fn append_handle_pin_locked(wallet_path: &Path, rec: &HandlePinRecord) -> io::Result<()> {
    let path = handle_pins_path(wallet_path);
    let store = open_handle_pins_store(wallet_path)?;
    if !xcr_sdk::EncryptedSegmentedLog::has_segments(&path) && path.exists() {
        let legacy = load_legacy_handle_pins(&path)?;
        let mut lines: Vec<String> = legacy.iter().map(format_handle_pin_record).collect();
        lines.push(format_handle_pin_record(rec));
        let refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        store.append_batch(&refs)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        return Ok(());
    }
    let line = format_handle_pin_record(rec);
    let _ = store.append_record(line.as_bytes())?;
    Ok(())
}

/// Checks an `@handle.xcr` resolution against locked segmented `<wallet>.handlepins`:
/// - On first observation, appends `(normalized_name, stealth_meta_id_hex, owner_hex, owner_since_epoch)`
///   in `O(1)` under an OS file lock (`[S5-H4]`).
/// - On subsequent observations, refuses with `io::ErrorKind::PermissionDenied` if the resolved
///   `StealthMetaAddress::id()` or `owner` differs from the pinned values.
pub(crate) fn check_or_record_handle_tofu_pin(
    wallet_path: &Path,
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    owner_since_epoch: u64,
) -> io::Result<()> {
    let meta = StealthMetaAddress::from_uri(stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid stealth URI for `@{normalized_name}.xcr`"),
        )
    })?;
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network());

    let lock_path = {
        let mut p = handle_pins_path(wallet_path).into_os_string();
        p.push(".tofu.lock");
        PathBuf::from(p)
    };
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        xcr_sdk::owner_only::create_owner_only_dir(parent)?;
    }
    let lock = xcr_sdk::owner_only::open_or_create_lock_file(&lock_path)?;
    lock.lock()?;

    let pins = load_handle_pins(wallet_path)?;
    if let Some(existing) = pins
        .iter()
        .find(|p| p.network == net && p.normalized_name == normalized_name)
    {
        if existing.stealth_meta_id_hex != meta_id_hex {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: @{normalized_name}.xcr changed its stealth receiving key since first seen; verify with the recipient or call approve_handle_key_change"
                ),
            ));
        }
        if existing.owner_hex != owner_hex {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: @{normalized_name}.xcr changed its owner address since first seen; verify with the recipient or call approve_handle_key_change"
                ),
            ));
        }
        return Ok(());
    }

    let rec = HandlePinRecord {
        network: net.to_owned(),
        normalized_name: normalized_name.to_owned(),
        stealth_meta_id_hex: meta_id_hex,
        owner_hex,
        owner_since_epoch,
    };
    append_handle_pin_locked(wallet_path, &rec)
}

type SeedHandlePinKey = (String, Address, String);

/// Deterministic LRU cache bounding `SEED_HANDLE_PINS` to [`MAX_SEED_HANDLE_PINS`] (`4,096`)
/// entries so long-running exchange/merchant processes never leak memory (`[S5-H4]`).
#[derive(Default)]
struct SeedHandlePinLru {
    tick: u64,
    capacity: usize,
    entries: std::collections::HashMap<SeedHandlePinKey, (String, String, u64)>,
    order: std::collections::BTreeMap<u64, SeedHandlePinKey>,
}

impl SeedHandlePinLru {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            tick: 0,
            capacity: capacity.max(1),
            entries: std::collections::HashMap::new(),
            order: std::collections::BTreeMap::new(),
        }
    }

    fn get_and_touch(&mut self, key: &SeedHandlePinKey) -> Option<(String, String)> {
        let (meta, owner, old_tick) = self.entries.get_mut(key)?;
        let prev = *old_tick;
        self.tick = self.tick.saturating_add(1);
        *old_tick = self.tick;
        let out = (meta.clone(), owner.clone());
        self.order.remove(&prev);
        self.order.insert(self.tick, key.clone());
        Some(out)
    }

    fn insert(&mut self, key: SeedHandlePinKey, meta: String, owner: String) {
        if let Some((_, _, old_tick)) = self.entries.remove(&key) {
            self.order.remove(&old_tick);
        }
        while self.entries.len() >= self.capacity {
            if let Some((&oldest_tick, _)) = self.order.iter().next() {
                if let Some(evicted_key) = self.order.remove(&oldest_tick) {
                    self.entries.remove(&evicted_key);
                }
            } else {
                break;
            }
        }
        self.tick = self.tick.saturating_add(1);
        self.order.insert(self.tick, key.clone());
        self.entries.insert(key, (meta, owner, self.tick));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

static SEED_HANDLE_PINS: std::sync::OnceLock<std::sync::Mutex<SeedHandlePinLru>> =
    std::sync::OnceLock::new();

static SEED_HANDLE_PIN_WALLETS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<Address, PathBuf>>,
> = std::sync::OnceLock::new();

fn seed_handle_pins() -> &'static std::sync::Mutex<SeedHandlePinLru> {
    SEED_HANDLE_PINS.get_or_init(|| {
        std::sync::Mutex::new(SeedHandlePinLru::with_capacity(MAX_SEED_HANDLE_PINS))
    })
}

fn seed_handle_pin_wallets()
-> &'static std::sync::Mutex<std::collections::HashMap<Address, PathBuf>> {
    SEED_HANDLE_PIN_WALLETS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Associates a wallet file's `seed` with its role-scoped `<wallet>.handlepins` store
/// (pass [`handle_pins_anchor_for_role`] so duress decoy sessions stay isolated in `temp_dir()`)
/// so seed-only helpers (`safe_send`, `merchant`, `batch_fast_pay`, etc.) persist TOFU pins
/// across process restarts (`16 H-02`, `DA-C4-04`).
pub fn register_handle_pin_wallet(seed: &[u8; 32], wallet_path: PathBuf) {
    let (wallet_addr, _) = crate::helpers::active_account_for_seed(seed);
    if let Ok(mut map) = seed_handle_pin_wallets().lock() {
        map.insert(wallet_addr, wallet_path);
    }
}

/// Returns the registered per-wallet handle-pin anchor path for `addr`, if any wallet has been
/// unlocked in this process for that active account address.
pub fn registered_handle_pin_wallet_for_addr(addr: &Address) -> Option<PathBuf> {
    seed_handle_pin_wallets()
        .lock()
        .ok()
        .and_then(|map| map.get(addr).cloned())
}

#[cfg(not(test))]
fn default_global_handle_pins_anchor() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XCR_HANDLE_PINS_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("default.wallet"));
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(local).join("xcr").join("default.wallet"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("xcr").join("default.wallet"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("xcr")
                    .join("default.wallet"),
            );
        }
    }
    None
}

#[cfg(test)]
fn default_global_handle_pins_anchor() -> Option<PathBuf> {
    None
}

/// Enforces persistent Trust-On-First-Use (`TOFU`) handle pinning for callers that do not pass an
/// explicit wallet path (such as `cli_resolve_account_address` and `lookup_onchain_handle`,
/// `16 H-02`). Persists to disk in production builds and enforces process-wide TOFU in-memory.
pub(crate) fn check_or_record_default_handle_tofu_pin(
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    owner_since_epoch: u64,
) -> io::Result<()> {
    if let Some(anchor) = default_global_handle_pins_anchor() {
        check_or_record_handle_tofu_pin(
            &anchor,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        )?;
    }
    let meta = StealthMetaAddress::from_uri(stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid stealth URI for `@{normalized_name}.xcr`"),
        )
    })?;
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network()).to_owned();
    let key = (net, Address([0u8; 32]), normalized_name.to_owned());

    let mut pins = seed_handle_pins()
        .lock()
        .map_err(|_| io::Error::other("handle pin lock poisoned"))?;
    if let Some((pinned_meta, pinned_owner)) = pins.get_and_touch(&key) {
        if pinned_meta != meta_id_hex || pinned_owner != owner_hex {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: @{normalized_name}.xcr changed its owner or stealth receiving key since first seen; verify with the recipient or call approve_handle_key_change"
                ),
            ));
        }
        return Ok(());
    }
    pins.insert(key, meta_id_hex, owner_hex);
    Ok(())
}

/// Enforces Trust-On-First-Use (`TOFU`) handle pinning for in-memory seed callers (such as
/// `safe_send`), persisting to `<wallet>.handlepins` whenever `seed` is associated with an on-disk
/// wallet (or the user's persistent handle-pin store in non-test builds) and checking BOTH the
/// resolved `owner` and `StealthMetaAddress::id()` (`16 H-02`, `[S5-H4]`).
pub(crate) fn check_or_record_seed_handle_tofu_pin(
    seed: &[u8; 32],
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    owner_since_epoch: u64,
) -> io::Result<()> {
    let (wallet_addr, _) = crate::helpers::active_account_for_seed(seed);
    if let Some(wp) = registered_handle_pin_wallet_for_addr(&wallet_addr) {
        check_or_record_handle_tofu_pin(
            &wp,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        )?;
    } else if let Some(anchor) = default_global_handle_pins_anchor() {
        check_or_record_handle_tofu_pin(
            &anchor,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        )?;
    }
    let meta = StealthMetaAddress::from_uri(stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid stealth URI for `@{normalized_name}.xcr`"),
        )
    })?;
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network()).to_owned();
    let key = (net, wallet_addr, normalized_name.to_owned());

    let mut pins = seed_handle_pins()
        .lock()
        .map_err(|_| io::Error::other("handle pin lock poisoned"))?;
    if let Some((pinned_meta, pinned_owner)) = pins.get_and_touch(&key) {
        if pinned_meta != meta_id_hex || pinned_owner != owner_hex {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: @{normalized_name}.xcr changed its owner or stealth receiving key since first seen; verify with the recipient before paying"
                ),
            ));
        }
        return Ok(());
    }
    pins.insert(key, meta_id_hex, owner_hex);
    Ok(())
}

/// Explicitly approves and updates the in-memory TOFU pin for `raw_handle` after out-of-band
/// verification with the recipient.
pub fn approve_seed_handle_key_change(
    seed: &[u8; 32],
    raw_handle: &str,
    owner: &Address,
    stealth_uri: &str,
) -> io::Result<()> {
    let canon = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", raw_handle.trim()),
        )
    })?;
    let meta = StealthMetaAddress::from_uri(stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid stealth URI for `@{canon}.xcr`"),
        )
    })?;
    let net = network_file_name(cli_network()).to_owned();
    let (wallet_addr, _) = crate::helpers::active_account_for_seed(seed);
    let mut pins = seed_handle_pins()
        .lock()
        .map_err(|_| io::Error::other("handle pin lock poisoned"))?;
    pins.insert(
        (net, wallet_addr, canon),
        meta.id().to_hex(),
        owner.to_hex(),
    );
    Ok(())
}

/// Loads recorded `@handle.xcr` TOFU pins for an unlocked `WalletFile`.
/// Under a duress decoy PIN (`SlotRole::Decoy`), reads strictly from the isolated
/// `<wallet>.decoy.handlepins` store so real wallet pins are never disclosed (`IFR-05`).
pub fn cli_load_handle_pins(wallet_path: &WalletFile) -> io::Result<Vec<HandlePinRecord>> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    load_handle_pins(&anchor)
}

fn approve_handle_key_change_with_ambient_anchor(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
    ambient_anchor: Option<&Path>,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let canon = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", raw_handle.trim()),
        )
    })?;
    let NodeRpcResponse::HandleResolution {
        found: true,
        owner,
        stealth_uri,
        owner_since_epoch,
        ..
    } = cli_resolve_onchain_handle(raw_handle, node_addr)?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("handle `@{canon}.xcr` is not registered"),
        ));
    };
    let meta = StealthMetaAddress::from_uri(&stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("RPC returned invalid stealth URI for handle `@{canon}.xcr`"),
        )
    })?;
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network());

    let rec = HandlePinRecord {
        network: net.to_owned(),
        normalized_name: canon.clone(),
        stealth_meta_id_hex: meta_id_hex,
        owner_hex,
        owner_since_epoch,
    };

    if role.is_decoy() {
        // Duress decoy wallets update ONLY the `temp_dir()` scratch handlepins anchor and decoy
        // seed cache, NEVER touching `<wallet>.handlepins`, `default.wallet.handlepins`, or
        // creating any `.decoy.*` forensic tell in the wallet directory (`IFR-05`, `RB2-H5`).
        let decoy_anchor = decoy_handle_pins_anchor(wallet_path.path());
        append_handle_pin_locked(&decoy_anchor, &rec)?;
        approve_seed_handle_key_change(seed.as_bytes(), &canon, &owner, &stealth_uri)?;
        return Ok(stealth_uri);
    }

    append_handle_pin_locked(wallet_path.path(), &rec)?;
    if let Some(anchor) = ambient_anchor {
        append_handle_pin_locked(anchor, &rec)?;
    }
    // Keep the seed & default TOFU caches in sync with the explicitly approved key rotation.
    let _ = approve_seed_handle_key_change(seed.as_bytes(), &canon, &owner, &stealth_uri);
    if let Ok(mut pins) = seed_handle_pins().lock() {
        pins.insert(
            (net.to_owned(), Address([0u8; 32]), canon),
            rec.stealth_meta_id_hex,
            rec.owner_hex,
        );
    }
    Ok(stealth_uri)
}

/// Explicitly approves and updates the pinned stealth receiving key for `raw_handle` in
/// `<wallet>.handlepins` (and `default.wallet.handlepins` when the ambient store is active)
/// after out-of-band verification with the recipient, returning the newly pinned `stealth_uri`.
/// Under a duress decoy PIN, updates ONLY `<wallet>.decoy.handlepins` (`IFR-05`).
pub fn cli_approve_handle_key_change(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let ambient = default_global_handle_pins_anchor();
    approve_handle_key_change_with_ambient_anchor(
        wallet_path,
        raw_handle,
        node_addr,
        ambient.as_deref(),
    )
}

/// Resolves `raw_handle` across multiple distinct `peers`, requiring at least `2` reachable peers
/// to return identical validated `(owner, stealth_uri)` and rejecting any peer equivocation.
pub fn cli_corroborate_handle(
    raw_handle: &str,
    peers: &[SocketAddr],
) -> io::Result<NodeRpcResponse> {
    let canon = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", raw_handle.trim()),
        )
    })?;
    let mut unique_peers: Vec<SocketAddr> = Vec::with_capacity(peers.len());
    for &p in peers {
        let cp = xcr_p2p::canonical_peer_addr(p);
        if !unique_peers
            .iter()
            .any(|q| xcr_p2p::canonical_peer_addr(*q) == cp)
        {
            unique_peers.push(p);
        }
    }
    if unique_peers.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle corroboration requires at least 2 distinct peer addresses",
        ));
    }

    let mut agreed: Option<(bool, Address, String, NodeRpcResponse)> = None;
    let mut agreed_count = 0usize;
    for peer in unique_peers {
        let resp = match cli_resolve_onchain_handle(raw_handle, peer) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
            Err(_) => continue,
        };
        let NodeRpcResponse::HandleResolution {
            found,
            owner,
            ref stealth_uri,
            ..
        } = resp
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected ResolveHandle reply from {peer}: {resp:?}"),
            ));
        };
        let clean_uri = stealth_uri.trim().to_owned();
        if let Some((exp_found, exp_owner, ref exp_uri, _)) = agreed {
            if found != exp_found || owner != exp_owner || clean_uri != *exp_uri {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "SECURITY ALERT: peers disagreed on @{canon}.xcr resolution (peer {peer} conflicted)"
                    ),
                ));
            }
            agreed_count += 1;
        } else {
            agreed = Some((found, owner, clean_uri, resp));
            agreed_count = 1;
        }
    }

    if agreed_count < 2 {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!(
                "fewer than 2 peers answered handle corroboration for @{canon}.xcr ({agreed_count} reachable)"
            ),
        ));
    }
    let Some((found, _, _, resp)) = agreed else {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("no peers answered handle corroboration for @{canon}.xcr"),
        ));
    };
    if !found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("handle `@{canon}.xcr` is not registered"),
        ));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn handle_resolution_rejects_mismatched_name_zero_owner_and_bad_stealth_uri() {
        let valid_uri = xcr_sdk::stealth_keypair(&[0x55; 32])
            .meta_address()
            .to_uri();
        let owner = Address([0x11; 32]);

        let ok = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner,
            stealth_uri: valid_uri.clone(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", ok).is_ok());

        let wrong_name = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "mallory".to_owned(),
            owner,
            stealth_uri: valid_uri.clone(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", wrong_name).is_err());

        let zero_owner = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner: Address([0u8; 32]),
            stealth_uri: valid_uri,
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", zero_owner).is_err());

        let bad_uri = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner,
            stealth_uri: "address/private:not_valid_hex".to_owned(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", bad_uri).is_err());
    }

    #[test]
    fn handle_tofu_pinning_blocks_key_substitution_until_approved_and_corroborates_peers() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!("xcr-handle-tofu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet = WalletFile::new(dir.join("payer.wallet"));
        crate::save_wallet_seed(&wallet, &[0x91; 32]).unwrap();

        let alice_meta_1 = xcr_sdk::stealth_keypair(&[0x61; 32]).meta_address();
        let alice_uri_1 = alice_meta_1.to_uri();
        let alice_meta_2 = xcr_sdk::stealth_keypair(&[0x62; 32]).meta_address();
        let alice_uri_2 = alice_meta_2.to_uri();
        let owner = Address([0x22; 32]);

        let rotated = Arc::new(AtomicBool::new(false));
        let rotated_srv = Arc::clone(&rotated);
        let uri1_srv = alice_uri_1.clone();
        let uri2_srv = alice_uri_2.clone();

        let stop_a = Arc::new(AtomicBool::new(false));
        let stop_a_srv = Arc::clone(&stop_a);
        let mut node_a =
            DatagramEndpoint::bind_loopback(0xa301, Duration::from_millis(200)).unwrap();
        let node_a_addr = node_a.local_addr();
        let srv_a = thread::spawn(move || {
            while !stop_a_srv.load(Ordering::SeqCst) {
                let Ok((src, pkt)) = node_a.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                assert!(matches!(req, NodeRpcRequest::ResolveHandle { .. }));
                let uri = if rotated_srv.load(Ordering::SeqCst) {
                    uri2_srv.clone()
                } else {
                    uri1_srv.clone()
                };
                let resp = NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: "alice".to_owned(),
                    owner,
                    stealth_uri: uri,
                    owner_since_epoch: 12,
                };
                let _ = node_a.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. First lookup records TOFU pin in `<wallet>.handlepins`:
        let (resolved_1, _, _) =
            crate::resolve_recipient_destination(Some(wallet.path()), "@alice.xcr", node_a_addr)
                .unwrap();
        assert_eq!(resolved_1, alice_meta_1);
        let pins = load_handle_pins(wallet.path()).unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].normalized_name, "alice");
        assert_eq!(pins[0].stealth_meta_id_hex, alice_meta_1.id().to_hex());

        // 2. Second lookup with identical key succeeds:
        let (resolved_again, _, _) =
            crate::resolve_recipient_destination(Some(wallet.path()), "@alice.xcr", node_a_addr)
                .unwrap();
        assert_eq!(resolved_again, alice_meta_1);

        // 3. Key changes on node -> TOFU guard blocks with `PermissionDenied` and actionable alert:
        rotated.store(true, Ordering::SeqCst);
        let err =
            crate::resolve_recipient_destination(Some(wallet.path()), "@alice.xcr", node_a_addr)
                .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains(
                "SECURITY ALERT: @alice.xcr changed its stealth receiving key since first seen; verify with the recipient or call approve_handle_key_change"
            ),
            "unexpected TOFU message: {err}"
        );

        // 4. Explicit `cli_approve_handle_key_change` updates the pin and allows subsequent resolution:
        let approved_uri =
            cli_approve_handle_key_change(&wallet, "@alice.xcr", node_a_addr).unwrap();
        assert_eq!(approved_uri, alice_uri_2);
        let (resolved_2, _, _) =
            crate::resolve_recipient_destination(Some(wallet.path()), "@alice.xcr", node_a_addr)
                .unwrap();
        assert_eq!(resolved_2, alice_meta_2);
        stop_a.store(true, Ordering::SeqCst);
        srv_a.join().unwrap();

        // 5. Multi-peer handle corroboration (`cli_corroborate_handle`):
        assert!(cli_corroborate_handle("@alice.xcr", &[node_a_addr, node_a_addr]).is_err());

        let stop_peers = Arc::new(AtomicBool::new(false));
        let mut peer1 =
            DatagramEndpoint::bind_loopback(0xa302, Duration::from_millis(200)).unwrap();
        let peer1_addr = peer1.local_addr();
        let mut peer2 =
            DatagramEndpoint::bind_loopback(0xa303, Duration::from_millis(200)).unwrap();
        let peer2_addr = peer2.local_addr();
        let mut peer_evil =
            DatagramEndpoint::bind_loopback(0xa304, Duration::from_millis(200)).unwrap();
        let peer_evil_addr = peer_evil.local_addr();

        let p1_uri = alice_uri_2.clone();
        let sp1 = Arc::clone(&stop_peers);
        let t1 = thread::spawn(move || {
            while !sp1.load(Ordering::SeqCst) {
                if let Ok((src, _)) = peer1.recv_packet() {
                    let resp = NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "alice".to_owned(),
                        owner,
                        stealth_uri: p1_uri.clone(),
                        owner_since_epoch: 12,
                    };
                    let _ = peer1.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });
        let p2_uri = alice_uri_2.clone();
        let sp2 = Arc::clone(&stop_peers);
        let t2 = thread::spawn(move || {
            while !sp2.load(Ordering::SeqCst) {
                if let Ok((src, _)) = peer2.recv_packet() {
                    let resp = NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "alice".to_owned(),
                        owner,
                        stealth_uri: p2_uri.clone(),
                        owner_since_epoch: 12,
                    };
                    let _ = peer2.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });
        let evil_uri = alice_uri_1;
        let spe = Arc::clone(&stop_peers);
        let te = thread::spawn(move || {
            while !spe.load(Ordering::SeqCst) {
                if let Ok((src, _)) = peer_evil.recv_packet() {
                    let resp = NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "alice".to_owned(),
                        owner,
                        stealth_uri: evil_uri.clone(),
                        owner_since_epoch: 12,
                    };
                    let _ =
                        peer_evil.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        let corr_ok = cli_corroborate_handle("@alice.xcr", &[peer1_addr, peer2_addr]).unwrap();
        assert!(matches!(
            corr_ok,
            NodeRpcResponse::HandleResolution { found: true, .. }
        ));

        let corr_conflict =
            cli_corroborate_handle("@alice.xcr", &[peer1_addr, peer_evil_addr]).unwrap_err();
        assert_eq!(corr_conflict.kind(), io::ErrorKind::InvalidData);
        assert!(corr_conflict.to_string().contains("SECURITY ALERT"));

        stop_peers.store(true, Ordering::SeqCst);
        t1.join().unwrap();
        t2.join().unwrap();
        te.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handle_registration_uses_fresh_random_salt_for_reregistration() {
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let mut server =
            DatagramEndpoint::bind_loopback(0xa311, Duration::from_millis(500)).unwrap();
        let server_addr = server.local_addr();
        let captured = Arc::new(Mutex::new(Vec::<([u8; 16], xcr_primitives::Hash32)>::new()));
        let captured_srv = Arc::clone(&captured);

        let srv = thread::spawn(move || {
            let mut registrations = 0usize;
            while registrations < 2 {
                let (src, pkt) = server.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                match req {
                    NodeRpcRequest::GetStatus => {
                        let resp = NodeRpcResponse::Status {
                            epoch: xcr_primitives::EpochId(DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS),
                            circulating_supply: Amount::from_credits(1_000).unwrap(),
                            total_burned: Amount::ZERO,
                            finalized_tx_count: 1,
                            state_root: xcr_primitives::Hash32::from_bytes([0x11; 32]),
                            validator_address: Address::from_bytes([0x01; 32]),
                        };
                        let _ = server.send_1rtt_raw(
                            src,
                            ChannelTag::ClientRpcResponse,
                            &resp.encode(),
                        );
                    }
                    NodeRpcRequest::RegisterOrTransferHandle {
                        is_transfer: false,
                        tx_id,
                        normalized_name,
                        actor,
                        actor_pubkey,
                        stealth_uri,
                        fee,
                        salt,
                        signature_bytes,
                        ..
                    } => {
                        registrations += 1;
                        let expected_tx_id = xcr_sdk::handle_register_digest(
                            &crate::cli_chain(),
                            &normalized_name,
                            &actor,
                            &stealth_uri,
                            fee,
                            &salt,
                        );
                        assert_eq!(tx_id, expected_tx_id);
                        assert!(xcr_sdk::verify_handle_sig(
                            &actor_pubkey,
                            &actor,
                            &tx_id,
                            &signature_bytes
                        ));
                        captured_srv.lock().unwrap().push((salt, tx_id));
                        let resp = NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: fee,
                            new_state_root: xcr_primitives::Hash32::ZERO,
                            message: "registered".to_owned(),
                        };
                        let _ = server.send_1rtt_raw(
                            src,
                            ChannelTag::ClientRpcResponse,
                            &resp.encode(),
                        );
                    }
                    other => panic!("unexpected handle RPC: {other:?}"),
                }
            }
        });

        let seed = [0x42u8; 32];
        let (h1, r1) = cli_register_handle_with_seed(&seed, "@rereg.xcr", server_addr).unwrap();
        let (h2, r2) = cli_register_handle_with_seed(&seed, "@rereg.xcr", server_addr).unwrap();
        assert_eq!(h1, "@rereg.xcr");
        assert_eq!(h2, "@rereg.xcr");
        assert!(matches!(
            r1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert!(matches!(
            r2,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        srv.join().unwrap();

        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0].0, [0u8; 16], "salt must be randomly generated");
        assert_ne!(seen[1].0, [0u8; 16], "salt must be randomly generated");
        assert_ne!(
            seen[0].0, seen[1].0,
            "consecutive registrations must use distinct salts"
        );
        assert_ne!(
            seen[0].1, seen[1].1,
            "distinct salts must yield distinct tx_ids so released handles can be re-registered"
        );
    }

    #[test]
    fn seed_handle_pin_lru_evicts_oldest_and_segmented_handlepins_appends_locked() {
        // 1. Deterministic LRU cap keeps `SEED_HANDLE_PINS` bounded (`<= MAX_SEED_HANDLE_PINS`).
        let mut lru = SeedHandlePinLru::with_capacity(3);
        let addr = Address::from_bytes([0xaa; 32]);
        lru.insert(
            ("practice".into(), addr, "a".into()),
            "m1".into(),
            "o1".into(),
        );
        lru.insert(
            ("practice".into(), addr, "b".into()),
            "m2".into(),
            "o2".into(),
        );
        lru.insert(
            ("practice".into(), addr, "c".into()),
            "m3".into(),
            "o3".into(),
        );
        // Touch "a" so "b" becomes least recently used.
        assert_eq!(
            lru.get_and_touch(&("practice".into(), addr, "a".into())),
            Some(("m1".into(), "o1".into()))
        );
        lru.insert(
            ("practice".into(), addr, "d".into()),
            "m4".into(),
            "o4".into(),
        );
        assert_eq!(lru.len(), 3);
        assert!(
            lru.get_and_touch(&("practice".into(), addr, "b".into()))
                .is_none()
        );
        assert!(
            lru.get_and_touch(&("practice".into(), addr, "a".into()))
                .is_some()
        );

        // 2. Segmented locked `<wallet>.handlepins` migrates legacy TSV & appends in O(1).
        let dir = std::env::temp_dir().join(format!(
            "xcr_handlepins_seg_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("shop.wallet");
        let meta1 = xcr_sdk::stealth_keypair(&[0x11; 32]).meta_address();
        let meta2 = xcr_sdk::stealth_keypair(&[0x22; 32]).meta_address();
        let owner = Address::from_bytes([0x33; 32]);
        let legacy_tsv = format!(
            "{}\tlegacy\t{}\t{}\t5\n",
            network_file_name(cli_network()),
            meta1.id().to_hex(),
            owner.to_hex()
        );
        xcr_sdk::owner_only::write_owner_only_file(
            &handle_pins_path(&wallet_path),
            legacy_tsv.as_bytes(),
        )
        .unwrap();
        check_or_record_handle_tofu_pin(&wallet_path, "fresh", &owner, &meta2.to_uri(), 9).unwrap();
        assert!(xcr_sdk::EncryptedSegmentedLog::has_segments(
            &handle_pins_path(&wallet_path)
        ));
        assert!(!handle_pins_path(&wallet_path).exists());
        let pins = load_handle_pins(&wallet_path).unwrap();
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0].normalized_name, "legacy");
        assert_eq!(pins[1].normalized_name, "fresh");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn handle_registration_signs_launch_month_50x_dutch_decay_and_density_tier_fees() {
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let mut server =
            DatagramEndpoint::bind_loopback(0xa312, Duration::from_millis(500)).unwrap();
        let server_addr = server.local_addr();
        let fees = Arc::new(Mutex::new(Vec::<Amount>::new()));
        let fees_srv = Arc::clone(&fees);

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (src, pkt) = server.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                match req {
                    NodeRpcRequest::RegisterOrTransferHandle {
                        is_transfer: false,
                        tx_id,
                        normalized_name,
                        actor,
                        actor_pubkey,
                        stealth_uri,
                        fee,
                        salt,
                        signature_bytes,
                        ..
                    } => {
                        let expected_tx_id = xcr_sdk::handle_register_digest(
                            &crate::cli_chain(),
                            &normalized_name,
                            &actor,
                            &stealth_uri,
                            fee,
                            &salt,
                        );
                        assert_eq!(tx_id, expected_tx_id);
                        assert!(xcr_sdk::verify_handle_sig(
                            &actor_pubkey,
                            &actor,
                            &tx_id,
                            &signature_bytes
                        ));
                        fees_srv.lock().unwrap().push(fee);
                        let resp = NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: fee,
                            new_state_root: xcr_primitives::Hash32::ZERO,
                            message: "registered".to_owned(),
                        };
                        let _ = server.send_1rtt_raw(
                            src,
                            ChannelTag::ClientRpcResponse,
                            &resp.encode(),
                        );
                    }
                    other => panic!("unexpected handle RPC: {other:?}"),
                }
            }
        });

        let seed = [0x49u8; 32];
        // 1. Launch-month Epoch 0 scarce 3-char handle signs 50.0 XCR (`20 HIGH-11`).
        let (h1, _) = cli_register_handle_with_seed_at_epoch(
            &seed,
            "@dao.xcr",
            0,
            DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
            0,
            server_addr,
        )
        .unwrap();
        assert_eq!(h1, "@dao.xcr");
        // 2. Post-launch >100k density tier for 5+ char handle signs 2x = 0.20 XCR (`20 HIGH-11`).
        let (h2, _) = cli_register_handle_with_seed_at_epoch(
            &seed,
            "@alice.xcr",
            DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
            DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
            100_000,
            server_addr,
        )
        .unwrap();
        assert_eq!(h2, "@alice.xcr");
        srv.join().unwrap();

        let recorded = fees.lock().unwrap();
        assert_eq!(recorded[0], Amount::from_credits(50).unwrap());
        assert_eq!(recorded[1], Amount::from_chips(20).unwrap());
    }

    #[test]
    fn ifr05_approve_handle_key_change_syncs_ambient_store_and_isolates_decoy_handlepins() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_ifr05_handlepins_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let wallet_disk_path = dir.join("paired.wallet");
        let ambient_anchor = dir.join("default.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let real_wallet = WalletFile::with_passphrase(
            &wallet_disk_path,
            xcr_sdk::ZeroizingPassphrase::from("real-pass-99"),
        );
        crate::wallet_file::save_wallet_seed(&real_wallet, &real_seed).unwrap();
        crate::duress_pin::set_duress_pin(&wallet_disk_path, "real-pass-99", "decoy-pass-99", None)
            .unwrap();
        let decoy_wallet = WalletFile::with_passphrase(
            &wallet_disk_path,
            xcr_sdk::ZeroizingPassphrase::from("decoy-pass-99"),
        );

        let owner_v1 = xcr_sdk::account_keypair(&[0x31; 32]).address();
        let uri_v1 = xcr_sdk::stealth_keypair(&[0x31; 32])
            .meta_address()
            .to_uri();
        let owner_v2 = xcr_sdk::account_keypair(&[0x32; 32]).address();
        let uri_v2 = xcr_sdk::stealth_keypair(&[0x32; 32])
            .meta_address()
            .to_uri();

        // Seed initial pin in both real `<wallet>.handlepins` and ambient `default.wallet.handlepins`.
        check_or_record_handle_tofu_pin(&wallet_disk_path, "bob", &owner_v1, &uri_v1, 10).unwrap();
        check_or_record_handle_tofu_pin(&ambient_anchor, "bob", &owner_v1, &uri_v1, 10).unwrap();

        let mut ep = DatagramEndpoint::bind_loopback(0xa319, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let uri_v2_srv = uri_v2.clone();
        let srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                assert!(matches!(req, NodeRpcRequest::ResolveHandle { .. }));
                calls_srv.fetch_add(1, Ordering::Relaxed);
                let resp = NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: "bob".into(),
                    owner: owner_v2,
                    stealth_uri: uri_v2_srv.clone(),
                    owner_since_epoch: 20,
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Approving under decoy wallet writes ONLY to the isolated `temp_dir()` scratch anchor
        //    (`RB2-H5`), leaves ZERO `.decoy.*` files in `dir`, and MUST NOT overwrite real
        //    `<wallet>.handlepins` or `default.wallet.handlepins`!
        let decoy_approved = approve_handle_key_change_with_ambient_anchor(
            &decoy_wallet,
            "@bob.xcr",
            node_addr,
            Some(&ambient_anchor),
        )
        .unwrap();
        assert_eq!(decoy_approved, uri_v2);
        let decoy_anchor = decoy_handle_pins_anchor(&wallet_disk_path);
        assert!(
            !decoy_anchor.starts_with(&dir),
            "RB2-H5: decoy handlepins anchor must live outside wallet_dir in temp_dir()"
        );
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !fname.contains(".decoy"),
                "RB2-H5: forensic `.decoy.*` file `{fname}` must NEVER appear in wallet_dir"
            );
        }
        assert_eq!(
            cli_load_handle_pins(&decoy_wallet).unwrap()[0].owner_hex,
            owner_v2.to_hex()
        );
        assert_eq!(
            cli_load_handle_pins(&real_wallet).unwrap()[0].owner_hex,
            owner_v1.to_hex(),
            "decoy approval MUST NOT pollute real wallet <wallet>.handlepins"
        );
        assert_eq!(
            load_handle_pins(&ambient_anchor).unwrap()[0].owner_hex,
            owner_v1.to_hex(),
            "decoy approval MUST NOT pollute ambient default.wallet.handlepins"
        );

        // 2. Approving under real wallet updates BOTH `<wallet>.handlepins` AND ambient store!
        let real_approved = approve_handle_key_change_with_ambient_anchor(
            &real_wallet,
            "@bob.xcr",
            node_addr,
            Some(&ambient_anchor),
        )
        .unwrap();
        assert_eq!(real_approved, uri_v2);
        assert_eq!(
            cli_load_handle_pins(&real_wallet).unwrap()[0].owner_hex,
            owner_v2.to_hex()
        );
        assert_eq!(
            load_handle_pins(&ambient_anchor).unwrap()[0].owner_hex,
            owner_v2.to_hex()
        );
        assert!(
            check_or_record_handle_tofu_pin(&ambient_anchor, "bob", &owner_v2, &uri_v2, 20).is_ok()
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert!(calls.load(Ordering::Relaxed) >= 2);
        if let Some(decoy_dir) = decoy_anchor.parent() {
            let _ = std::fs::remove_dir_all(decoy_dir);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
