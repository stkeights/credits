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

//! Changing an account's key from a wallet (`docs/KEY_ROTATION_PLAN.md`): the account keeps its
//! address, balance, handles, and plans, and from the seal that runs the change only the new
//! wallet's key (including agile PQ `SLH-DSA-256s` `0x07` or `HybridMlDsa87`) acts for it.
//! Key rotation ships enabled at Mainnet Genesis Epoch 0.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use xcr_consensus::NetworkProfile;
use xcr_crypto::custody_codecs::sidecars::{
    AccountBindingRecord, decode_account_binding, encode_account_binding,
};
use xcr_crypto::{ForsHashSuite, Keypair, SignatureScheme};
use xcr_p2p::{EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::key_rotation::{
    KeyRecord, MultisigEscapePolicy, escape_keypair, escape_keypair_shake256,
    escape_root_register_digest_for, plan_escape_key_change_durable, plan_escape_root_pop_durable,
    plan_escape_root_replace_durable, plan_key_change_with_scheme,
    plan_multisig_escape_policy_fors_shake256, plan_multisig_escape_policy_slh_dsa_256s,
    plan_post_lattice_migration,
};
use xcr_sdk::{
    FORS_POP_USES, FileForsLeafStore, MAX_FORS_POST_POP_USES, MAX_FORS_USES, RotatedAccountBinding,
    SlotRole,
};
use xcr_state_transition::key_rotation::encode_escape_reg_sig_with_pop;
use xcr_wire_protocol::rpc_key_rotation::EscapeKeyReplacementWire;

use crate::helpers::build_weight_fee_request;
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{
    WalletFile, cli_chain, cli_keys_seed, cli_network, cli_sidecar_path, cli_sidecar_path_for_role,
    load_master_seed_with_role_zeroizing, load_wallet_seed_with_role_zeroizing,
    load_wallet_seed_zeroizing, sidecar_path_for_network,
};

type ActiveAccountWalletMap = HashMap<[u8; 32], (PathBuf, NetworkProfile)>;

static SEED_ACTIVE_ACCOUNT_WALLETS: OnceLock<Mutex<ActiveAccountWalletMap>> = OnceLock::new();

fn seed_active_account_wallets() -> &'static Mutex<ActiveAccountWalletMap> {
    SEED_ACTIVE_ACCOUNT_WALLETS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[inline]
fn seed_wallet_registry_key(net_seed: &[u8; 32]) -> [u8; 32] {
    xcr_crypto::domain_hash("XCR.WALLET.KEY_CHANGE_REG.V1", &[net_seed]).0
}

/// Associates a non-decoy wallet file's network-scoped `net_seed` with its on-disk `wallet_path`
/// and explicit [`NetworkProfile`] so seed-only helpers ([`resolve_active_account_for_seed`]) read
/// the exact network-scoped `<wallet>.accountbinding` without relying on process-global
/// [`cli_network()`] (`S6 #1`).
pub fn register_active_account_wallet_for_network(
    net_seed: &[u8; 32],
    wallet_path: PathBuf,
    network: NetworkProfile,
) {
    let key = seed_wallet_registry_key(net_seed);
    if let Ok(mut map) = seed_active_account_wallets().lock() {
        map.insert(key, (wallet_path, network));
    }
}

/// Associates a non-decoy wallet file's network `seed` with its on-disk `wallet_path` on the
/// active [`cli_network()`], delegating to [`register_active_account_wallet_for_network`] (`C-30`).
pub fn register_active_account_wallet(net_seed: &[u8; 32], wallet_path: PathBuf) {
    register_active_account_wallet_for_network(net_seed, wallet_path, cli_network());
}

fn registered_active_account_wallet(net_seed: &[u8; 32]) -> Option<(PathBuf, NetworkProfile)> {
    let key = seed_wallet_registry_key(net_seed);
    seed_active_account_wallets()
        .lock()
        .ok()
        .and_then(|map| map.get(&key).cloned())
}

/// Network-scoped owner-only sidecar path (`<wallet>.accountbinding` on Mainnet,
/// `<wallet>.testnet.accountbinding` on TestnetBeta, `<wallet>.devnet.accountbinding` on
/// LocalDevnet) for an explicit [`NetworkProfile`], independent of process-global [`cli_network()`].
pub fn account_binding_path_for_network(wallet_path: &Path, network: NetworkProfile) -> PathBuf {
    sidecar_path_for_network(wallet_path, network, "accountbinding")
}

/// Network-scoped owner-only sidecar path (`<wallet>.accountbinding`) storing the persistent
/// `(account_address, active_scheme, generation)` binding for a wallet after key rotation
/// (including post-lattice `SLH-DSA-256s` `0x07` migrations; `[S5-E5]`).
pub fn account_binding_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "accountbinding")
}

/// Role-isolated `.accountbinding` sidecar path: `SlotRole::Decoy` sessions are routed into an
/// isolated scratch directory and NEVER read or overwrite the primary wallet's `.accountbinding`.
pub(crate) fn account_binding_path_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: SlotRole,
) -> PathBuf {
    cli_sidecar_path_for_role(wallet_path, seed, role, "accountbinding")
}

/// Persists `binding` to an explicit owner-only `binding_path` using the canonical `xcr-protocol`
/// `XCRABND1` codec.
pub(crate) fn save_rotated_account_binding_at(
    binding_path: &Path,
    binding: &RotatedAccountBinding,
) -> io::Result<()> {
    let rec = AccountBindingRecord {
        account_address: binding.account_address,
        active_scheme: binding.active_scheme,
        generation: binding.generation,
    };
    let buf = encode_account_binding(&rec).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported non-agile account binding scheme {:?}",
                binding.active_scheme
            ),
        )
    })?;
    xcr_secrets::owner_only::write_owner_only_file(binding_path, &buf)
}

/// Persists `binding` to `<wallet>.accountbinding` with owner-only permissions using the
/// canonical `xcr-protocol` `XCRABND1` codec so subsequent spends and balance queries
/// automatically target `binding.account_address` using `binding.active_scheme` (`[S5-E5]`).
pub fn save_rotated_account_binding(
    wallet_path: &Path,
    binding: &RotatedAccountBinding,
) -> io::Result<()> {
    save_rotated_account_binding_at(&account_binding_path(wallet_path), binding)
}

/// Loads any persisted [`RotatedAccountBinding`] from an explicit `binding_path` via the canonical
/// `xcr-protocol` `XCRABND1` decoder.
pub(crate) fn load_any_rotated_account_binding_at(
    binding_path: &Path,
) -> Option<RotatedAccountBinding> {
    let raw = xcr_secrets::owner_only::read_owner_only_file(binding_path).ok()?;
    let rec = decode_account_binding(&raw)?;
    Some(RotatedAccountBinding {
        account_address: rec.account_address,
        active_scheme: rec.active_scheme,
        generation: rec.generation,
    })
}

/// Loads any persisted [`RotatedAccountBinding`] stored beside `wallet_path` for an explicit
/// [`NetworkProfile`], independent of process-global [`cli_network()`] (`S6 #1`).
pub fn load_any_rotated_account_binding_for_network(
    wallet_path: &Path,
    network: NetworkProfile,
) -> Option<RotatedAccountBinding> {
    load_any_rotated_account_binding_at(&account_binding_path_for_network(wallet_path, network))
}

/// Loads any persisted [`RotatedAccountBinding`] stored beside `wallet_path`, if present and
/// valid (`[S5-E5]`), via the canonical `xcr-protocol` `XCRABND1` decoder.
pub fn load_any_rotated_account_binding(wallet_path: &Path) -> Option<RotatedAccountBinding> {
    load_any_rotated_account_binding_at(&account_binding_path(wallet_path))
}

/// Loads the persisted [`RotatedAccountBinding`] for `expected_account`, or returns `None` if
/// none is saved or the saved binding targets a different account (`[S5-E5]`).
pub fn load_rotated_account_binding(
    wallet_path: &Path,
    expected_account: Address,
) -> Option<RotatedAccountBinding> {
    load_any_rotated_account_binding(wallet_path).filter(|b| b.account_address == expected_account)
}

/// Resolves the active `(account_address, active_keypair, binding_opt)` for `net_seed`,
/// optional `wallet_path`, and an explicit [`NetworkProfile`], reading that network's
/// `<wallet>.accountbinding` without relying on global [`cli_network()`] (`S6 #1`).
pub fn active_account_for_wallet_on_network(
    wallet_path: Option<&Path>,
    net_seed: &[u8; 32],
    network: NetworkProfile,
) -> (Address, Keypair, Option<RotatedAccountBinding>) {
    if let Some(binding) =
        wallet_path.and_then(|wp| load_any_rotated_account_binding_for_network(wp, network))
        && let Some(kp) = xcr_sdk::account_keypair_for_scheme(net_seed, binding.active_scheme)
    {
        return (binding.account_address, kp, Some(binding));
    }
    let kp = xcr_sdk::account_keypair(net_seed);
    (kp.address(), kp, None)
}

/// Resolves the active `(account_address, active_keypair, binding_opt)` for `net_seed` and
/// optional `wallet_path` (`C-30b`), reading `<wallet>.accountbinding` whenever present so a
/// rotated wallet NEVER gets locked out by hardcoding `account_keypair(seed).address()`.
pub fn active_account_for_wallet(
    wallet_path: Option<&Path>,
    net_seed: &[u8; 32],
) -> (Address, Keypair, Option<RotatedAccountBinding>) {
    active_account_for_wallet_on_network(wallet_path, net_seed, cli_network())
}

/// Seed-only active-account resolver (`C-30`, `S6 #1`): looks up any non-decoy `(wallet_path,
/// network)` registered for `net_seed` and loads its exact network-scoped
/// `<wallet>.accountbinding` sidecar without relying on process-global [`cli_network()`],
/// falling back cleanly to `account_keypair(net_seed)`.
pub fn resolve_active_account_for_seed(
    net_seed: &[u8; 32],
) -> (Address, Keypair, Option<RotatedAccountBinding>) {
    if let Some((wp, network)) = registered_active_account_wallet(net_seed) {
        return active_account_for_wallet_on_network(Some(&wp), net_seed, network);
    }
    let kp = xcr_sdk::account_keypair(net_seed);
    (kp.address(), kp, None)
}

/// Returns the active on-chain account [`Address`] for `wallet_path` (respecting any persisted
/// `<wallet>.accountbinding` after key rotation and isolating decoy sessions; `C-30b`).
pub fn cli_active_account_address(wallet_path: &WalletFile) -> io::Result<Address> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (addr, _, _) = active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    Ok(addr)
}

/// Network-scoped owner-only directory (`<wallet>.fors-leaves`) storing durable write-before-sign
/// FORS escape-key signature counters ([`FileForsLeafStore`], `C-30`).
pub fn fors_leaf_store_dir(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "fors-leaves")
}

/// Role-isolated FORS leaf store directory: `SlotRole::Decoy` sessions are routed into an isolated
/// scratch directory and NEVER touch or corrupt the primary wallet's FORS usage counters.
pub(crate) fn fors_leaf_store_dir_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: SlotRole,
) -> PathBuf {
    cli_sidecar_path_for_role(wallet_path, seed, role, "fors-leaves")
}

/// Computes the minimum number of prior FORS signatures already consumed on-chain for
/// `escape_root` from the account's live on-chain [`KeyRecord`] (`C-30`).
///
/// Whenever `record.escape_root == Some(*escape_root)`:
/// - Initial registration with mandatory `XCRPOP01` PoP consumed at least `FORS_POP_USES` (`1`)
///   FORS signature.
/// - Each completed key rotation (`record.generation`) may also have consumed a FORS escape
///   signature.
///
/// Therefore a seed-restored device whose local FORS leaf store is missing MUST recover to at
/// least `FORS_POP_USES + record.generation` (clamped to [`MAX_FORS_USES`] = `4`) so it NEVER
/// silently resets the counter to `0` and reuses a FORS signature slot.
pub fn reconciled_onchain_fors_min_uses(record: Option<&KeyRecord>, escape_root: &Hash32) -> u32 {
    match record {
        Some(r) if r.escape_root == Some(*escape_root) => FORS_POP_USES
            .saturating_add(r.generation)
            .min(MAX_FORS_USES),
        _ => 0,
    }
}

/// Opens a [`FileForsLeafStore`] for a **brand-new, never-registered** FORS escape key, calling
/// [`FileForsLeafStore::register_new_key`] ONLY if no counter exists yet (refusing to reset any
/// existing counter).
fn open_fors_store_for_new_key(
    fors_dir: &Path,
    escape_root: &Hash32,
) -> io::Result<FileForsLeafStore> {
    let mut store = FileForsLeafStore::open(fors_dir)?;
    match store.used_signatures(escape_root) {
        Ok(_) => Ok(store),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            store.register_new_key(escape_root)?;
            Ok(store)
        }
        Err(e) => Err(e),
    }
}

/// Opens a [`FileForsLeafStore`] for an **already-registered on-chain** FORS escape key.
///
/// **NEVER** auto-resets a missing `.leaf` counter to `0` via `register_new_key`! If the local
/// counter file is missing (e.g., seed restored onto a fresh device), requires an authenticated
/// on-chain `observed_uses >= 1` floor and recovers via
/// [`FileForsLeafStore::recover_existing_key`] (failing closed if `observed_uses == 0`).
pub(crate) fn open_fors_store_for_root(
    fors_dir: &Path,
    escape_root: &Hash32,
    observed_uses: u32,
) -> io::Result<FileForsLeafStore> {
    let mut store = FileForsLeafStore::open(fors_dir)?;
    match store.used_signatures(escape_root) {
        Ok(existing) => {
            if observed_uses > existing {
                let _ = store.advance_at_least(escape_root, observed_uses)?;
            }
            Ok(store)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if observed_uses == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "FORS leaf counter missing for already-registered escape key and observed_uses == 0; refusing unauthenticated reset to 0",
                ));
            }
            let _ = store.recover_existing_key(escape_root, observed_uses.min(MAX_FORS_USES))?;
            Ok(store)
        }
        Err(e) => Err(e),
    }
}

/// Resolves the live on-chain [`RotatedAccountBinding`] for `account` (defaulting to the saved
/// binding or `master_seed`'s genesis account address) by querying `GetKeyRecord`, and refreshes
/// `<wallet>.accountbinding` when `wallet_path` is provided (`[S5-E5]`).
pub fn resolve_account_binding(
    wallet_path: Option<&Path>,
    master_seed: &[u8; 32],
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<RotatedAccountBinding> {
    let target = account
        .or_else(|| {
            wallet_path
                .and_then(load_any_rotated_account_binding)
                .map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(master_seed).address());
    let record = cli_key_record(&target, node)?;
    let binding = RotatedAccountBinding::from_key_record(target, record.as_ref());
    if let Some(wp) = wallet_path
        && (binding.generation > 0 || binding.active_scheme != xcr_sdk::ACCOUNT_SCHEME)
    {
        save_rotated_account_binding(wp, &binding)?;
    }
    Ok(binding)
}

/// `account`'s key record as the node holds it: `None` if its key never changed.
pub fn cli_key_record(account: &Address, node: SocketAddr) -> io::Result<Option<KeyRecord>> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetKeyRecord { account: *account },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::KeyRecordInfo { record, .. } => Ok(record),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a key record query: {other:?}"),
        )),
    }
}

/// Single-account [`xcr_sdk::key_rotation::AccountKeys`] adapter backed by a live `GetKeyRecord`
/// lookup or local authenticated active keypair (`DA-C4-05`).
#[derive(Clone, Debug)]
pub struct SingleAccountKeys {
    pub account: Address,
    pub record: Option<KeyRecord>,
}

impl xcr_sdk::key_rotation::AccountKeys for SingleAccountKeys {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        (*account == self.account).then_some(self.record).flatten()
    }
}

/// Multi-account [`xcr_sdk::key_rotation::AccountKeys`] map for verifying batches of offers,
/// grants, or relay codes across multiple rotated accounts (`DA-C4-05`).
#[derive(Clone, Debug, Default)]
pub struct MapAccountKeys {
    pub records: std::collections::BTreeMap<Address, KeyRecord>,
}

impl xcr_sdk::key_rotation::AccountKeys for MapAccountKeys {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        self.records.get(account).copied()
    }
}

/// Fetches the live on-chain [`KeyRecord`] for `account` via `GetKeyRecord` and returns a
/// [`SingleAccountKeys`] adapter implementing [`xcr_sdk::key_rotation::AccountKeys`] so rotated
/// `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s`, and `HybridMultisig`
/// signatures verify cleanly across wallet flows (`DA-C4-05`).
pub fn rpc_account_keys_for(
    node_addr: SocketAddr,
    account: Address,
) -> io::Result<SingleAccountKeys> {
    let record = cli_key_record(&account, node_addr)?;
    Ok(SingleAccountKeys { account, record })
}

/// Builds a local [`SingleAccountKeys`] adapter for a wallet's own active rotated
/// `(account, active_pubkey)` so offline sidecar reads and self-signed records verify cleanly
/// without an extra RPC round-trip (`DA-C4-05`).
pub(crate) fn local_account_keys_for(
    account: Address,
    active_pubkey: xcr_crypto::PublicKey,
) -> SingleAccountKeys {
    let record = (active_pubkey.to_address() != account).then_some(KeyRecord {
        generation: 1,
        active_pubkey,
        escape_root: None,
        escape_signed_only: false,
    });
    SingleAccountKeys { account, record }
}

/// Peeks `(account, pubkey)` from standard `[id: 32][account: 32][scheme: 1][root: 32]` wire
/// headers shared by `LimitedKeyGrant`, `DigitalCheque`, `MeteredCheque`, and `AtomicSwapOffer`
/// so callers only issue `GetKeyRecord` when `pubkey.to_address() != account` (`DA-C4-05`).
pub(crate) fn peek_account_and_pubkey(raw: &[u8]) -> Option<(Address, xcr_crypto::PublicKey)> {
    if raw.len() < 97 {
        return None;
    }
    let account = Address::from_bytes(raw[32..64].try_into().ok()?);
    let scheme = SignatureScheme::from_u8(raw[64])?;
    let merkle_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
    Some((
        account,
        xcr_crypto::PublicKey {
            scheme,
            merkle_root,
        },
    ))
}

fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a status query: {other:?}"),
        )),
    }
}

/// Hands `account` (by default the account `current` was made for or bound to) from the active
/// key of `current` to the default key of `new`. Persists the resulting [`RotatedAccountBinding`]
/// beside `new` when accepted so `new` is immediately spendable (`[S5-E5]`).
pub fn cli_change_account_key(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_change_account_key_with_scheme(current, new, account, xcr_sdk::ACCOUNT_SCHEME, node)
}

/// Suite-agile key rotation handing `account` from `current`'s active key (detected from on-chain
/// `KeyRecord`) to `new`'s key under `new_scheme` (including NIST Level-5 post-lattice
/// `SignatureScheme::SlhDsa256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, or `Hybrid65`; `[S5-E5]`).
///
/// On `ContractReceipt { accepted: true, .. }`, persists `<new>.accountbinding` so `new` can
/// immediately query balances and sign spends for `account` under `new_scheme`.
pub fn cli_change_account_key_with_scheme(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    new_scheme: SignatureScheme,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (current_seed, current_role) = load_wallet_seed_with_role_zeroizing(current)?;
    let (new_master, new_role) = load_master_seed_with_role_zeroizing(new)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let current_binding_path =
        account_binding_path_for_role(current.path(), current_seed.as_bytes(), current_role);
    let account = account
        .or_else(|| {
            load_any_rotated_account_binding_at(&current_binding_path).map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(current_seed.as_bytes()).address());
    let record = cli_key_record(&account, node)?;
    let current_scheme = record
        .as_ref()
        .map_or(xcr_sdk::ACCOUNT_SCHEME, |r| r.active_pubkey.scheme);
    let epoch = node_epoch(node)?;
    let cert_res = plan_key_change_with_scheme(
        &cli_chain(),
        &account,
        record.as_ref(),
        current_seed.as_bytes(),
        current_scheme,
        &new_seed,
        new_scheme,
        epoch,
    );
    let new_binding_path = account_binding_path_for_role(new.path(), &new_seed, new_role);
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: new_scheme,
            generation: cert.generation,
        };
        save_rotated_account_binding_at(&new_binding_path, &binding)?;
    }
    Ok(resp)
}

/// Post-lattice emergency / century migration rotating `account` directly from its active scheme
/// to NIST Level-5 pure hash-based **`SLH-DSA-256s` (`0x07`)** (`[S5-E5]`).
///
/// Persists `<new>.accountbinding` when accepted so `new` is immediately spendable under `0x07`.
pub fn cli_rotate_account_to_slh_dsa_256s(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (current_seed, current_role) = load_wallet_seed_with_role_zeroizing(current)?;
    let (new_master, new_role) = load_master_seed_with_role_zeroizing(new)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let current_binding_path =
        account_binding_path_for_role(current.path(), current_seed.as_bytes(), current_role);
    let account = account
        .or_else(|| {
            load_any_rotated_account_binding_at(&current_binding_path).map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(current_seed.as_bytes()).address());
    let record = cli_key_record(&account, node)?;
    let epoch = node_epoch(node)?;
    let cert_res = plan_post_lattice_migration(
        &cli_chain(),
        &account,
        record.as_ref(),
        current_seed.as_bytes(),
        &new_seed,
        epoch,
    );
    let new_binding_path = account_binding_path_for_role(new.path(), &new_seed, new_role);
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: cert.generation,
        };
        save_rotated_account_binding_at(&new_binding_path, &binding)?;
    }
    Ok(resp)
}

/// Rotates an account (including `--escape-only` accounts, resolving `[S5-E5]`'s lockout!) using
/// the hash-based FORS escape key derived from `escape_wallet` (auto-matching both `FORS-SHA256`
/// and century-hardened `FORS-SHAKE256` against the on-chain `KeyRecord::escape_root`) to
/// `new_wallet` under `new_scheme` (e.g. `SignatureScheme::SlhDsa256s`).
///
/// Persists FORS escape-key usage durably on disk BEFORE signing via [`FileForsLeafStore`]
/// (`plan_escape_key_change_durable`, `C-30`) under the canonical [`MAX_FORS_USES`] (`4`)
/// lifetime budget, and persists `<new_wallet>.accountbinding` (isolated by `SlotRole`) when
/// accepted so `new_wallet` is immediately spendable.
pub fn cli_rotate_account_with_escape_key(
    escape_wallet: &WalletFile,
    new_wallet: &WalletFile,
    account: Option<Address>,
    new_scheme: SignatureScheme,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_rotate_account_with_escape_key_with_budget(
        escape_wallet,
        new_wallet,
        account,
        new_scheme,
        MAX_FORS_USES,
        node,
    )
}

/// Like [`cli_rotate_account_with_escape_key`] with an explicit durable FORS signature cap
/// (`max_signatures`, clamped to [`MAX_FORS_USES`] = `4`; `C-30`).
pub fn cli_rotate_account_with_escape_key_with_budget(
    escape_wallet: &WalletFile,
    new_wallet: &WalletFile,
    account: Option<Address>,
    new_scheme: SignatureScheme,
    max_signatures: u32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (escape_seed, escape_role) = load_wallet_seed_with_role_zeroizing(escape_wallet)?;
    let (new_master, new_role) = load_master_seed_with_role_zeroizing(new_wallet)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let escape_binding_path =
        account_binding_path_for_role(escape_wallet.path(), escape_seed.as_bytes(), escape_role);
    let account = account
        .or_else(|| {
            load_any_rotated_account_binding_at(&escape_binding_path).map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(escape_seed.as_bytes()).address());
    let Some(record) = cli_key_record(&account, node)? else {
        xcr_sdk::wipe_bytes(&mut new_seed);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account has no on-chain KeyRecord / escape key registered",
        ));
    };
    let Some(expected_root) = record.escape_root else {
        xcr_sdk::wipe_bytes(&mut new_seed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this account has no registered escape key",
        ));
    };
    let mut escape_kp = {
        let shake = escape_keypair_shake256(escape_seed.as_bytes());
        if shake.public_key().root == expected_root {
            shake
        } else {
            let sha256 = escape_keypair(escape_seed.as_bytes());
            if sha256.public_key().root == expected_root {
                sha256
            } else {
                xcr_sdk::wipe_bytes(&mut new_seed);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "escape_wallet's FORS-SHAKE256 and FORS-SHA256 escape roots do not match the account's registered escape_root",
                ));
            }
        }
    };
    let min_prior_uses = reconciled_onchain_fors_min_uses(Some(&record), &expected_root);
    let fors_dir =
        fors_leaf_store_dir_for_role(escape_wallet.path(), escape_seed.as_bytes(), escape_role);
    let mut fors_store = match open_fors_store_for_root(&fors_dir, &expected_root, min_prior_uses) {
        Ok(s) => s,
        Err(e) => {
            xcr_sdk::wipe_bytes(&mut new_seed);
            return Err(e);
        }
    };
    let epoch = match node_epoch(node) {
        Ok(ep) => ep,
        Err(e) => {
            xcr_sdk::wipe_bytes(&mut new_seed);
            return Err(e);
        }
    };
    let cert_res = plan_escape_key_change_durable(
        &cli_chain(),
        &account,
        &record,
        &mut escape_kp,
        &mut fors_store,
        max_signatures.min(MAX_FORS_USES),
        &new_seed,
        new_scheme,
        epoch,
    );
    let new_binding_path = account_binding_path_for_role(new_wallet.path(), &new_seed, new_role);
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: new_scheme,
            generation: cert.generation,
        };
        save_rotated_account_binding_at(&new_binding_path, &binding)?;
    }
    Ok(resp)
}

fn register_escape_key_with_pop_inner(
    wallet: &WalletFile,
    use_shake256: bool,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet)?;
    let wp_opt = (!role.is_decoy()).then_some(wallet.path());
    let (account, mut account_kp, _) = active_account_for_wallet(wp_opt, seed.as_bytes());
    let record = cli_key_record(&account, node)?;
    if record.as_ref().is_some_and(|r| r.escape_root.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this account already has an escape key; use cli_replace_escape_key to replace it",
        ));
    }
    let mut escape_kp = if use_shake256 {
        escape_keypair_shake256(seed.as_bytes())
    } else {
        escape_keypair(seed.as_bytes())
    };
    let escape_root = escape_kp.public_key().root;
    let chain = cli_chain();

    // Durably reserve slot 0 & sign the mandatory `XCRPOP01` FORS proof-of-possession via
    // `xcr_sdk::plan_escape_root_pop_durable` (`08 HIGH-07`, `C-30`), isolated by `SlotRole`.
    let fors_dir = fors_leaf_store_dir_for_role(wallet.path(), seed.as_bytes(), role);
    let mut fors_store = open_fors_store_for_new_key(&fors_dir, &escape_root)?;
    let pop_bytes = plan_escape_root_pop_durable(&chain, &account, &mut escape_kp, &mut fors_store)
        .map_err(io::Error::other)?;
    let pubkey = account_kp.public_key();

    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        |fee| {
            let tx_id = escape_root_register_digest_for(
                &chain,
                &account,
                &pubkey,
                &escape_root,
                fee,
                escape_signed_only,
            );
            let account_sig = xcr_sdk::sign_self_contained(&mut account_kp, tx_id.as_bytes());
            let sig =
                encode_escape_reg_sig_with_pop(&account_sig, &pop_bytes).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XCRPOP01 escape registration proof-of-possession envelope too large",
                    )
                })?;
            Ok::<_, io::Error>(NodeRpcRequest::RegisterEscapeKey(
                EscapeKeyRegistrationWire {
                    tx_id,
                    account,
                    pubkey,
                    escape_root,
                    fee,
                    escape_signed_only,
                    sig,
                },
            ))
        },
    )?;
    rpc_call(node, &req, DEFAULT_RPC_TIMEOUT)
}

/// Registers the FORS-SHA256 escape key derived from `wallet`'s seed for its active account with
/// mandatory `XCRPOP01` FORS proof-of-possession (`C-30`, `08 HIGH-07`), paying the canonical
/// weight-scaled fee.
pub fn cli_register_escape_key(
    wallet: &WalletFile,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    register_escape_key_with_pop_inner(wallet, false, escape_signed_only, node)
}

/// Registers the century-hardened **`FORS-SHAKE256-32x8`** escape key derived from `wallet`'s
/// seed with mandatory `XCRPOP01` FORS proof-of-possession (`C-30`, `08 HIGH-07`), paying the
/// canonical weight-scaled fee.
pub fn cli_register_escape_key_shake256(
    wallet: &WalletFile,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    register_escape_key_with_pop_inner(wallet, true, escape_signed_only, node)
}

/// Replaces `account`'s registered escape root via `NodeRpcRequest::ReplaceEscapeKey` (tag 216),
/// signed atomically by the **current** FORS escape key via
/// [`plan_escape_root_replace_durable`] (eliminating unlocked slot TOCTOU & PoP off-by-one) AND
/// attaching mandatory `XCRPOP01` FORS proof-of-possession over `new_escape_wallet`'s root via
/// [`plan_escape_root_pop_durable`] (`C-30`, `Audit 2A #7`).
///
/// Auto-detects whether the current escape root is `FORS-SHAKE256` or `FORS-SHA256`, enforces
/// `SlotRole::Decoy` isolation, and installs `new_escape_wallet`'s FORS escape root
/// (`use_shake256_new == true` for century-hardened `FORS-SHAKE256-32x8`).
pub fn cli_replace_escape_key_with_suite(
    old_escape_wallet: &WalletFile,
    new_escape_wallet: &WalletFile,
    account: Option<Address>,
    use_shake256_new: bool,
    escape_sig_slot: Option<u8>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (old_seed, old_role) = load_wallet_seed_with_role_zeroizing(old_escape_wallet)?;
    let (new_seed, new_role) = load_wallet_seed_with_role_zeroizing(new_escape_wallet)?;
    let old_binding_path =
        account_binding_path_for_role(old_escape_wallet.path(), old_seed.as_bytes(), old_role);
    let account = account
        .or_else(|| {
            load_any_rotated_account_binding_at(&old_binding_path).map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(old_seed.as_bytes()).address());
    let Some(record) = cli_key_record(&account, node)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account has no on-chain KeyRecord / escape key to replace",
        ));
    };
    let Some(old_escape_root) = record.escape_root else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this account has no registered escape key to replace",
        ));
    };
    let mut old_escape_kp = {
        let shake = escape_keypair_shake256(old_seed.as_bytes());
        if shake.public_key().root == old_escape_root {
            shake
        } else {
            let sha256 = escape_keypair(old_seed.as_bytes());
            if sha256.public_key().root == old_escape_root {
                sha256
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "old_escape_wallet does not match the account's registered escape_root",
                ));
            }
        }
    };
    let mut new_escape_kp = if use_shake256_new {
        escape_keypair_shake256(new_seed.as_bytes())
    } else {
        escape_keypair(new_seed.as_bytes())
    };
    let new_escape_root = new_escape_kp.public_key().root;
    if new_escape_root == Hash32::ZERO || new_escape_root == old_escape_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "new escape key root must be non-zero and distinct from current escape root",
        ));
    }

    let min_prior_uses = reconciled_onchain_fors_min_uses(Some(&record), &old_escape_root);
    let old_fors_dir =
        fors_leaf_store_dir_for_role(old_escape_wallet.path(), old_seed.as_bytes(), old_role);
    let mut old_fors_store =
        open_fors_store_for_root(&old_fors_dir, &old_escape_root, min_prior_uses)?;
    if let Some(req_slot) = escape_sig_slot {
        if u32::from(req_slot) >= MAX_FORS_POST_POP_USES {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "requested escape_sig_slot exceeds FORS post-PoP signature budget",
            ));
        }
        let target_used = FORS_POP_USES.saturating_add(u32::from(req_slot));
        let current_used = old_fors_store.used_signatures(&old_escape_root)?;
        if target_used < current_used {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "requested escape_sig_slot was already consumed; refusing FORS slot reuse",
            ));
        }
        if target_used > current_used {
            let _ = old_fors_store.advance_at_least(&old_escape_root, target_used)?;
        }
    }

    // Reserve slot 0 on `new_escape_wallet`'s FORS store and sign mandatory `XCRPOP01` PoP
    // over `new_escape_root` BEFORE consuming a slot on `old_escape_wallet`.
    let chain = cli_chain();
    let new_fors_dir =
        fors_leaf_store_dir_for_role(new_escape_wallet.path(), new_seed.as_bytes(), new_role);
    let mut new_fors_store = open_fors_store_for_new_key(&new_fors_dir, &new_escape_root)?;
    let new_pop_bytes =
        plan_escape_root_pop_durable(&chain, &account, &mut new_escape_kp, &mut new_fors_store)
            .map_err(io::Error::other)?;

    // Measure exact wire weight for the `XCRPOP01`-framed `(old_escape_sig, new_pop_bytes)` payload
    // so we consume strictly ONE locked FORS budget slot on `old_escape_wallet`.
    let old_sig_len = match old_escape_kp.hash_suite() {
        ForsHashSuite::Sha256V1 => xcr_crypto::FORS_SIGNATURE_BYTES,
        ForsHashSuite::Shake256V2 => xcr_crypto::FORS_VERSIONED_SIGNATURE_BYTES,
    };
    let dummy_envelope_len = 8 + 4 + old_sig_len + 4 + new_pop_bytes.len();
    let probe_req = NodeRpcRequest::ReplaceEscapeKey(EscapeKeyReplacementWire {
        tx_id: Hash32::ZERO,
        account,
        old_escape_root,
        new_escape_root,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        escape_sig_slot: 0,
        escape_sig: vec![0u8; dummy_envelope_len],
    });
    let fee = crate::helpers::weight_scaled_fee(MIN_BASE_FEE_BITS, &probe_req);

    // Atomically lock `old_fors_store`, derive exact on-chain `slot = used - FORS_POP_USES`,
    // fsync `used + 1` BEFORE signing, and emit `(slot, tx_id, old_escape_sig)` (zero TOCTOU!).
    let (slot, tx_id, old_escape_sig) = plan_escape_root_replace_durable(
        &chain,
        &account,
        &record,
        &mut old_escape_kp,
        &mut old_fors_store,
        &new_escape_root,
        fee,
        true,
    )
    .map_err(io::Error::other)?;
    let escape_sig =
        encode_escape_reg_sig_with_pop(&old_escape_sig, &new_pop_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "XCRPOP01 escape replacement proof-of-possession envelope too large",
            )
        })?;

    rpc_call(
        node,
        &NodeRpcRequest::ReplaceEscapeKey(EscapeKeyReplacementWire {
            tx_id,
            account,
            old_escape_root,
            new_escape_root,
            fee,
            escape_sig_slot: slot,
            escape_sig,
        }),
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Replaces `account`'s escape key with `new_escape_wallet`'s century-hardened
/// `FORS-SHAKE256-32x8` escape key (`C-30`, `NodeRpcRequest::ReplaceEscapeKey`).
pub fn cli_replace_escape_key_shake256(
    old_escape_wallet: &WalletFile,
    new_escape_wallet: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_replace_escape_key_with_suite(
        old_escape_wallet,
        new_escape_wallet,
        account,
        true,
        None,
        node,
    )
}

/// Replaces `account`'s escape key with `new_escape_wallet`'s `FORS-SHA256` escape key
/// (`C-30`, `NodeRpcRequest::ReplaceEscapeKey`).
pub fn cli_replace_escape_key(
    old_escape_wallet: &WalletFile,
    new_escape_wallet: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_replace_escape_key_with_suite(
        old_escape_wallet,
        new_escape_wallet,
        account,
        false,
        None,
        node,
    )
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by NIST Level-5 `SLH-DSA-256s`
/// (`0x07`) escape keys derived from `member_wallets` (`[S5-E5]`).
pub fn cli_plan_multisig_escape_policy_slh_dsa_256s(
    account: Address,
    escape_threshold: u8,
    member_wallets: &[&WalletFile],
    escape_signed_only: bool,
) -> io::Result<MultisigEscapePolicy> {
    let seeds: Vec<xcr_sdk::ZeroizingSeed> = member_wallets
        .iter()
        .map(|w| load_wallet_seed_zeroizing(*w))
        .collect::<io::Result<Vec<_>>>()?;
    let raw: Vec<[u8; 32]> = seeds.iter().map(|s| *s.as_bytes()).collect();
    let res = plan_multisig_escape_policy_slh_dsa_256s(
        account,
        escape_threshold,
        &raw,
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    drop(seeds);
    res
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by century-hardened
/// `FORS-SHAKE256-32x8` escape roots derived from `member_wallets` (`[S5-E5]`).
pub fn cli_plan_multisig_escape_policy_fors_shake256(
    account: Address,
    escape_threshold: u8,
    member_wallets: &[&WalletFile],
    escape_signed_only: bool,
) -> io::Result<MultisigEscapePolicy> {
    let seeds: Vec<xcr_sdk::ZeroizingSeed> = member_wallets
        .iter()
        .map(|w| load_wallet_seed_zeroizing(*w))
        .collect::<io::Result<Vec<_>>>()?;
    let raw: Vec<[u8; 32]> = seeds.iter().map(|s| *s.as_bytes()).collect();
    let res = plan_multisig_escape_policy_fors_shake256(
        account,
        escape_threshold,
        &raw,
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    drop(seeds);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::{DEFAULT_ACCOUNT_DAILY_LIMIT, Hash32};

    #[test]
    fn slh_dsa_256s_rotation_escape_only_rotation_and_immediate_spend_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_key_change_slh_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let old_wallet = WalletFile::new(dir.join("old.wallet"));
        let new_wallet = WalletFile::new(dir.join("new.wallet"));
        let esc_wallet = WalletFile::new(dir.join("esc.wallet"));
        let old_master = [0x21; 32];
        let new_master = [0x22; 32];
        let esc_master = [0x23; 32];
        crate::save_wallet_seed(&old_wallet, &old_master).unwrap();
        crate::save_wallet_seed(&new_wallet, &new_master).unwrap();
        crate::save_wallet_seed(&esc_wallet, &esc_master).unwrap();

        let old_keys = cli_keys_seed(&old_master);
        let new_keys = cli_keys_seed(&new_master);
        let esc_keys = cli_keys_seed(&esc_master);
        let old_addr = xcr_sdk::account_keypair(&old_keys).address();
        let esc_addr = xcr_sdk::account_keypair(&esc_keys).address();
        let expected_slh_pk = xcr_sdk::slh_dsa_256s_account_keypair(&new_keys).public_key();
        let esc_shake_root = escape_keypair_shake256(&esc_keys).public_key().root;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc501, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let esc_record = KeyRecord {
            active_pubkey: xcr_sdk::account_keypair(&esc_keys).public_key(),
            generation: 0,
            escape_root: Some(esc_shake_root),
            escape_signed_only: true,
        };
        let srv = std::thread::spawn(move || {
            let mut saw_slh_spend_sig = false;
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(100),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: (account == esc_addr).then_some(esc_record),
                    },
                    NodeRpcRequest::RotateAccountKey(wire) => {
                        assert_eq!(wire.new_pubkey.scheme, SignatureScheme::SlhDsa256s);
                        assert_eq!(wire.new_pubkey, expected_slh_pk);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0xaa; 32]),
                            amount: Amount::ZERO,
                            new_state_root: Hash32::from_bytes([0x22; 32]),
                            message: "rotated to SLH-DSA-256s".into(),
                        }
                    }
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, old_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(500).unwrap(),
                            nonce: 3,
                            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        xcr_sdk::verify_agile_account_message(
                            &expected_slh_pk,
                            tx.id.as_bytes(),
                            &tx.signature_bytes,
                        )
                        .expect("rotated SLH-DSA-256s spend signature must verify");
                        saw_slh_spend_sig = true;
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 40,
                            fee_worker: Amount::from_bits(5),
                            fee_burned: Amount::from_bits(1),
                            new_state_root: Hash32::from_bytes([0x33; 32]),
                            message: "accepted".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
            saw_slh_spend_sig
        });

        // 1. Rotate `old_wallet` -> `new_wallet` under `SLH-DSA-256s` (`0x07`).
        let rot =
            cli_rotate_account_to_slh_dsa_256s(&old_wallet, &new_wallet, None, node_addr).unwrap();
        assert!(matches!(
            rot,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        let saved_binding = load_any_rotated_account_binding(new_wallet.path()).unwrap();
        assert_eq!(saved_binding.account_address, old_addr);
        assert_eq!(saved_binding.active_scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(saved_binding.generation, 1);

        // 2. Immediately spend from `new_wallet` (auto-loads `.accountbinding`, targets `old_addr`,
        //    and signs with `SLH-DSA-256s`!).
        let recipient_uri = xcr_sdk::stealth_keypair(&[0x79; 32])
            .meta_address()
            .to_uri();
        let paid = crate::cli_send_compact_fast_payment_with_memo(
            &new_wallet,
            recipient_uri.as_bytes(),
            Amount::from_bits(50_000),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            "post-lattice spend",
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            paid,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        // 3. Escape-only account (`escape_signed_only == true`, FORS-SHAKE256) rotates cleanly to
        //    `SLH-DSA-256s` via `cli_rotate_account_with_escape_key`!
        let esc_rot = cli_rotate_account_with_escape_key(
            &esc_wallet,
            &new_wallet,
            None,
            SignatureScheme::SlhDsa256s,
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            esc_rot,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        stop.store(true, Ordering::Relaxed);
        assert!(srv.join().unwrap(), "expected verified SLH-DSA-256s spend");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seed_restored_fors_store_reconciles_onchain_escape_record_and_never_reuses_slot_zero() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_fors_reconcile_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("restored.wallet");
        let fors_dir = fors_leaf_store_dir(&wallet_path);
        let escape_root = Hash32::from_bytes([0x5e; 32]);

        // Refuses missing counter with `observed_uses == 0` (NEVER auto-resets to 0!).
        let err = open_fors_store_for_root(&fors_dir, &escape_root, 0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let active_record = KeyRecord {
            generation: 2,
            active_pubkey: xcr_sdk::account_keypair(&[0x11; 32]).public_key(),
            escape_root: Some(escape_root),
            escape_signed_only: true,
        };
        let min_uses = reconciled_onchain_fors_min_uses(Some(&active_record), &escape_root);
        assert_eq!(min_uses, 3);

        // Fresh/restored device with missing local FORS store recovers to >= 3 (never slot 0!).
        let store = open_fors_store_for_root(&fors_dir, &escape_root, min_uses).unwrap();
        assert_eq!(store.used_signatures(&escape_root).unwrap(), 3);

        // Stale backup with lower counter also fast-forwards monotonically up to `MAX_FORS_USES` (4).
        let newer_record = KeyRecord {
            generation: 4,
            ..active_record
        };
        let min_uses2 = reconciled_onchain_fors_min_uses(Some(&newer_record), &escape_root);
        assert_eq!(min_uses2, MAX_FORS_USES);
        let store2 = open_fors_store_for_root(&fors_dir, &escape_root, min_uses2).unwrap();
        assert_eq!(store2.used_signatures(&escape_root).unwrap(), MAX_FORS_USES);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_escape_key_attaches_xcrpop01_pop_uses_locked_slot_and_isolates_decoy() {
        use xcr_state_transition::key_rotation::decode_escape_reg_sig_with_pop;

        let dir = std::env::temp_dir().join(format!(
            "xcr_fors_replace_pop_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let old_wallet = WalletFile::new(dir.join("old_esc.wallet"));
        let new_wallet = WalletFile::new(dir.join("new_esc.wallet"));
        crate::save_wallet_seed(&old_wallet, &[0x41; 32]).unwrap();
        crate::save_wallet_seed(&new_wallet, &[0x42; 32]).unwrap();

        let old_seed = crate::load_wallet_seed_zeroizing(&old_wallet).unwrap();
        let new_seed = crate::load_wallet_seed_zeroizing(&new_wallet).unwrap();
        let acct = xcr_sdk::account_keypair(old_seed.as_bytes()).address();
        let old_root = escape_keypair_shake256(old_seed.as_bytes())
            .public_key()
            .root;
        let new_root = escape_keypair_shake256(new_seed.as_bytes())
            .public_key()
            .root;
        let rec = KeyRecord {
            active_pubkey: xcr_sdk::account_keypair(old_seed.as_bytes()).public_key(),
            generation: 0,
            escape_root: Some(old_root),
            escape_signed_only: false,
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc591, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let chain = cli_chain();
        let srv = std::thread::spawn(move || {
            let mut verified = false;
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: Some(rec),
                    },
                    NodeRpcRequest::ReplaceEscapeKey(wire) => {
                        assert_eq!(wire.account, acct);
                        assert_eq!(wire.old_escape_root, old_root);
                        assert_eq!(wire.new_escape_root, new_root);
                        // Slot 0 post-PoP (total FORS uses: 1 PoP -> 2 after replacement).
                        assert_eq!(wire.escape_sig_slot, 0);
                        let (old_sig, new_pop) = decode_escape_reg_sig_with_pop(&wire.escape_sig)
                            .expect("ReplaceEscapeKey MUST carry XCRPOP01 (old_sig, new_pop)");
                        assert!(!old_sig.is_empty());
                        assert!(
                            xcr_state_transition::key_rotation::verify_escape_root_pop(
                                &chain, &acct, &new_root, new_pop,
                            ),
                            "new_escape_root XCRPOP01 PoP must cryptographically verify!"
                        );
                        verified = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: wire.tx_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "replaced".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
            verified
        });

        let resp = cli_replace_escape_key_shake256(&old_wallet, &new_wallet, None, node_addr)
            .expect("replace escape key with XCRPOP01 PoP");
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        stop.store(true, Ordering::Relaxed);
        assert!(srv.join().unwrap());

        // Old key now at 2 uses (1 PoP + 1 replace); new key at 1 use (its registration PoP).
        let old_store = FileForsLeafStore::open(fors_leaf_store_dir(old_wallet.path())).unwrap();
        assert_eq!(old_store.used_signatures(&old_root).unwrap(), 2);
        let new_store = FileForsLeafStore::open(fors_leaf_store_dir(new_wallet.path())).unwrap();
        assert_eq!(new_store.used_signatures(&new_root).unwrap(), 1);

        // Decoy FORS dir & `.accountbinding` path NEVER collide with primary!
        let decoy_fors =
            fors_leaf_store_dir_for_role(old_wallet.path(), old_seed.as_bytes(), SlotRole::Decoy);
        assert_ne!(decoy_fors, fors_leaf_store_dir(old_wallet.path()));
        let decoy_bind =
            account_binding_path_for_role(old_wallet.path(), old_seed.as_bytes(), SlotRole::Decoy);
        assert_ne!(decoy_bind, account_binding_path(old_wallet.path()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s6_active_account_registry_isolates_networks_independently_of_global_cli_network() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_s6_net_binding_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let wallet_path = dir.join("multi_net.wallet");
        let master = xcr_sdk::new_master_seed();
        let wf = WalletFile::new(&wallet_path);
        crate::save_wallet_seed(&wf, &master).unwrap();

        let main_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::Mainnet);
        let test_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::TestnetBeta);
        let dev_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::LocalDevnet);

        let main_target_addr = Address::from_bytes([0xA1; 32]);
        let test_target_addr = Address::from_bytes([0xB2; 32]);
        let main_binding = RotatedAccountBinding {
            account_address: main_target_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 4,
        };
        let test_binding = RotatedAccountBinding {
            account_address: test_target_addr,
            active_scheme: SignatureScheme::HybridMlDsa87,
            generation: 2,
        };
        save_rotated_account_binding_at(
            &account_binding_path_for_network(&wallet_path, NetworkProfile::Mainnet),
            &main_binding,
        )
        .unwrap();
        save_rotated_account_binding_at(
            &account_binding_path_for_network(&wallet_path, NetworkProfile::TestnetBeta),
            &test_binding,
        )
        .unwrap();

        // Register via explicit `load_master_seed_with_role_zeroizing` (and verify explicit API too).
        let (loaded_master, role) = load_master_seed_with_role_zeroizing(&wf).unwrap();
        assert_eq!(loaded_master.as_bytes(), &master);
        assert_eq!(role, SlotRole::Alone);

        // Regardless of what process-global `cli_network()` is set to, each network seed MUST
        // resolve strictly its own network's `.accountbinding` sidecar!
        let (r_main_addr, r_main_kp, r_main_bind) =
            resolve_active_account_for_seed(main_seed.as_bytes());
        assert_eq!(r_main_addr, main_target_addr);
        assert_eq!(r_main_kp.public_key().scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(r_main_bind, Some(main_binding));

        let (r_test_addr, r_test_kp, r_test_bind) =
            resolve_active_account_for_seed(test_seed.as_bytes());
        assert_eq!(r_test_addr, test_target_addr);
        assert_eq!(
            r_test_kp.public_key().scheme,
            SignatureScheme::HybridMlDsa87
        );
        assert_eq!(r_test_bind, Some(test_binding));

        // Unrotated LocalDevnet seed stays unrotated (never contaminated by Mainnet/Testnet bindings).
        let expected_dev_addr = xcr_sdk::account_keypair(dev_seed.as_bytes()).address();
        let (r_dev_addr, r_dev_kp, r_dev_bind) =
            resolve_active_account_for_seed(dev_seed.as_bytes());
        assert_eq!(r_dev_addr, expected_dev_addr);
        assert_eq!(r_dev_kp.public_key().scheme, xcr_sdk::ACCOUNT_SCHEME);
        assert_eq!(r_dev_bind, None);

        // Also test direct `register_active_account_wallet_for_network` on a fresh path.
        let other_wallet = dir.join("other.wallet");
        let explicit_seed = [0xD7u8; 32];
        let explicit_addr = Address::from_bytes([0xC3; 32]);
        let explicit_bind = RotatedAccountBinding {
            account_address: explicit_addr,
            active_scheme: SignatureScheme::SlhDsa,
            generation: 7,
        };
        save_rotated_account_binding_at(
            &account_binding_path_for_network(&other_wallet, NetworkProfile::TestnetBeta),
            &explicit_bind,
        )
        .unwrap();
        register_active_account_wallet_for_network(
            &explicit_seed,
            other_wallet.clone(),
            NetworkProfile::TestnetBeta,
        );
        let (ex_addr, ex_kp, ex_b) = resolve_active_account_for_seed(&explicit_seed);
        assert_eq!(ex_addr, explicit_addr);
        assert_eq!(ex_kp.public_key().scheme, SignatureScheme::SlhDsa);
        assert_eq!(ex_b, Some(explicit_bind));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s6_active_account_registry_maps_distinct_network_profiles_without_global_cli_network() {
        let master = [0xE4u8; 32];
        let main_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::Mainnet);
        let test_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::TestnetBeta);
        let dev_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&master, NetworkProfile::LocalDevnet);
        let wallet_path = PathBuf::from("nonexistent_s6_iso.wallet");

        register_active_account_wallet_for_network(
            main_seed.as_bytes(),
            wallet_path.clone(),
            NetworkProfile::Mainnet,
        );
        register_active_account_wallet_for_network(
            test_seed.as_bytes(),
            wallet_path.clone(),
            NetworkProfile::TestnetBeta,
        );
        register_active_account_wallet_for_network(
            dev_seed.as_bytes(),
            wallet_path.clone(),
            NetworkProfile::LocalDevnet,
        );

        assert_eq!(
            registered_active_account_wallet(main_seed.as_bytes()),
            Some((wallet_path.clone(), NetworkProfile::Mainnet))
        );
        assert_eq!(
            registered_active_account_wallet(test_seed.as_bytes()),
            Some((wallet_path.clone(), NetworkProfile::TestnetBeta))
        );
        assert_eq!(
            registered_active_account_wallet(dev_seed.as_bytes()),
            Some((wallet_path.clone(), NetworkProfile::LocalDevnet))
        );

        let p_main = account_binding_path_for_network(&wallet_path, NetworkProfile::Mainnet);
        let p_test = account_binding_path_for_network(&wallet_path, NetworkProfile::TestnetBeta);
        let p_dev = account_binding_path_for_network(&wallet_path, NetworkProfile::LocalDevnet);
        assert_ne!(p_main, p_test);
        assert_ne!(p_main, p_dev);
        assert_ne!(p_test, p_dev);
        assert!(
            p_test
                .to_string_lossy()
                .ends_with(".testnet.accountbinding")
        );
        assert!(p_dev.to_string_lossy().ends_with(".devnet.accountbinding"));
    }
}
