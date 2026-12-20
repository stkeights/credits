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

//! On-chain @name.xcr handles: registering, transferring, releasing and resolving.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::node_rpc::rpc_call;
use xcr_crypto::StealthMetaAddress;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::handles::sign_handle_register_with_salt;
use xcr_sdk::{format_xcr_handle, normalize_xcr_handle, sign_handle_release, sign_handle_transfer};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::{
    cli_network, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing,
    network_file_name,
};

pub fn cli_register_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_register_handle_with_seed(seed.as_bytes(), raw_handle, node_addr)
}

pub fn cli_register_handle_with_seed(
    seed: &[u8; 32],
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    let salt = xcr_sdk::random_salt16("XCR.HANDLE.REGISTER.SALT.V1");
    let (norm, owner, pk, fee, tx_id, signature_bytes) =
        sign_handle_register_with_salt(&crate::cli_chain(), seed, raw_handle, &stealth_uri, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm.clone(),
            actor: owner,
            actor_pubkey: pk,
            target_owner: owner,
            stealth_uri,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm), resp))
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
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let new_owner = cli_resolve_account_address(new_owner_str, node_addr)?;
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let (norm, actor, pk, tx_id, signature_bytes) = sign_handle_transfer(
                &crate::cli_chain(),
                seed.as_bytes(),
                raw_handle,
                &new_owner,
                trimmed_uri,
                fee,
                salt,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            Ok::<_, io::Error>(NodeRpcRequest::RegisterOrTransferHandle {
                is_transfer: true,
                tx_id,
                normalized_name: norm,
                actor,
                actor_pubkey: pk,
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
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (normalized_name, owner, owner_pubkey, tx_id, signature_bytes) =
        sign_handle_release(&crate::cli_chain(), seed.as_bytes(), raw_handle, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReleaseHandle {
            tx_id,
            normalized_name,
            owner,
            owner_pubkey,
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

fn seed_handle_pins() -> &'static std::sync::Mutex<SeedHandlePinLru> {
    SEED_HANDLE_PINS.get_or_init(|| {
        std::sync::Mutex::new(SeedHandlePinLru::with_capacity(MAX_SEED_HANDLE_PINS))
    })
}

/// Enforces Trust-On-First-Use (`TOFU`) handle pinning for in-memory seed callers (such as
/// `safe_send`), checking BOTH the resolved `owner` and `StealthMetaAddress::id()` with bounded
/// LRU eviction (`<= MAX_SEED_HANDLE_PINS`, `[S5-H4]`).
pub(crate) fn check_or_record_seed_handle_tofu_pin(
    seed: &[u8; 32],
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
) -> io::Result<()> {
    let meta = StealthMetaAddress::from_uri(stealth_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid stealth URI for `@{normalized_name}.xcr`"),
        )
    })?;
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network()).to_owned();
    let wallet_addr = xcr_sdk::account_keypair(seed).address();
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
    let wallet_addr = xcr_sdk::account_keypair(seed).address();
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
/// Under a duress decoy PIN (`SlotRole::Decoy`), returns an empty list so real wallet pins are
/// never disclosed.
pub fn cli_load_handle_pins(wallet_path: &WalletFile) -> io::Result<Vec<HandlePinRecord>> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(Vec::new());
    }
    load_handle_pins(wallet_path.path())
}

/// Explicitly approves and updates the pinned stealth receiving key for `raw_handle` in
/// `<wallet>.handlepins` after out-of-band verification with the recipient, returning the newly
/// pinned `stealth_uri`.
pub fn cli_approve_handle_key_change(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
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
    if role.is_decoy() {
        approve_seed_handle_key_change(seed.as_bytes(), &canon, &owner, &stealth_uri)?;
        return Ok(stealth_uri);
    }
    let meta_id_hex = meta.id().to_hex();
    let owner_hex = owner.to_hex();
    let net = network_file_name(cli_network());

    let rec = HandlePinRecord {
        network: net.to_owned(),
        normalized_name: canon,
        stealth_meta_id_hex: meta_id_hex,
        owner_hex,
        owner_since_epoch,
    };
    append_handle_pin_locked(wallet_path.path(), &rec)?;
    Ok(stealth_uri)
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
    let (found, _, _, resp) = agreed.expect("agreed_count >= 2");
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
}
