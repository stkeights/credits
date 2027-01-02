// SPDX-License-Identifier: AGPL-3.0-only
//! Sealed `wallet.xcr` / multi-profile creation, recovery, compact `xcrsid1_...` stealth short
//! codes, `@handle.xcr` auto-claim, cursor-paginated stealth auto-sweep, `node.wallet` sweep,
//! duress `SlotRole::Decoy` isolation, and RPC payment dispatch.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_contracts::reward_policy::{
    PAY_TO_FILE, PAY_TO_POLICY_FILE, RewardTargetSpec, SignedRewardPolicy, pay_to_bytes,
    pay_to_handle_bytes, pay_to_pubkey,
};
use xcr_crypto::{PublicKey, Signature, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    MobileLightClient, RotatedAccountBinding, SlotRole, StealthMetaAddressV4, StealthViewKeyV4,
    ZeroizingPassphrase, ZeroizingSeed,
};
use xcr_wallet::guardian::{
    GUARDIAN_LOW_SIGNATURES_WARNING, GuardianAction, GuardianStatus, GuardianView,
    STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
};
use xcr_wallet::node_rpc::RecursiveCheckpointReply;
use xcr_wallet::pq_wallet::{
    ConsolidationBatchReport, EmergencyPoolExitRequest, EraMigrationRevivalRequest,
    PoolScanOptions, PoolView,
};
use xcr_wallet::private_default::{PayChoice, PayRoute, PaySent};
use xcr_wallet::stealth::StealthScanOptions;

use crate::activity::append_history_dedup;
use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};
use crate::profiles::{
    DEFAULT_PROFILE, active_profile_name, active_wallet_path, any_wallet_exists, decoy_node_dir,
    format_signature_scheme, has_active_wallet, normalize_profile_slug, profile_wallet_path,
    promote_pending_handle_for_role, read_pending_handle_norm_for_role, read_wallet_handle_display,
    read_wallet_handle_display_for_role, save_pending_handle, write_active_profile,
};
use crate::session_service::WalletSessionService;

/// Shown when a newly created wallet cannot immediately register its account because the node is offline.
pub const ACCOUNT_LATER: &str =
    "The account registers once the node is running. Start it from the Node tab.";

/// Shown when a wallet is created on Mainnet (no miner faucet grant; receiving XCR activates the account).
pub const MAINNET_ACCOUNT_NOTE: &str =
    "Your wallet is ready. Receiving XCR activates your account on Mainnet.";

/// Canonical default transaction fee (`MIN_BASE_FEE_BITS = 10,000,000 bits = 0.000010000000 XCR`, `C1`).
pub const DEFAULT_TX_FEE: Amount = Amount::from_bits(MIN_BASE_FEE_BITS);

const PAY_TO_OWNER_FILE: &str = "pay_to.owner";
const PAY_TO_HANDLE_FILE: &str = "pay_to";
const NODE_WALLET_FILE: &str = "node.wallet";
const LEGACY_MINER_WALLET_FILE: &str = "miner.wallet";
/// Cooldown window (1 consensus epoch = 60s) preventing duplicate random-salt handle registration
/// submissions within the same epoch (`18 M-08`).
const HANDLE_PENDING_OP_COOLDOWN_SECS: u64 = 60;

/// Outcome of a cursor-paginated stealth scan & claim pass (`C3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassiveStealthScan {
    pub scanned: usize,
    pub next_seq: u64,
    pub pending_bits: u128,
    pub settled_bits: u128,
    pub updated_balance: Option<Amount>,
}

/// A wallet that was just created. `words` is the 24-word phrase, shown once.
/// Secret fields (`words`, `card`) are redacted in `Debug` output and wiped on `Drop`.
#[derive(Clone)]
pub struct NewWallet {
    pub words: String,
    pub card: String,
    pub address: String,
    pub stealth: Option<String>,
    pub short_code: Option<String>,
    pub handle: Option<String>,
    pub note: String,
}

impl core::fmt::Debug for NewWallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NewWallet")
            .field("words", &"[REDACTED]")
            .field("card", &"[REDACTED]")
            .field("address", &self.address)
            .field("stealth", &self.stealth)
            .field("short_code", &self.short_code)
            .field("handle", &self.handle)
            .field("note", &self.note)
            .finish()
    }
}

impl Drop for NewWallet {
    fn drop(&mut self) {
        let mut words_bytes = std::mem::take(&mut self.words).into_bytes();
        xcr_secrets::zeroize_vec(&mut words_bytes);
        let mut card_bytes = std::mem::take(&mut self.card).into_bytes();
        xcr_secrets::zeroize_vec(&mut card_bytes);
    }
}

/// Atomically seals `seed` under `pin` into `path` without ever deleting an existing wallet file
/// prior to committing the newly sealed replacement.
pub(crate) fn save_wallet_seed_atomic(
    path: &Path,
    pin: &ZeroizingPassphrase,
    seed: &[u8; 32],
    replace: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    if !wallet_present(path) {
        let wallet = xcr_wallet::WalletFile::with_passphrase(path, pin.clone());
        return xcr_wallet::save_wallet_seed(&wallet, seed).map_err(|e| e.to_string());
    }
    if !replace {
        return Err("A wallet already exists. It was left as it is.".to_owned());
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| "Wallet path has no file name.".to_owned())?;
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".{:016x}.new", u64::from_le_bytes(nonce)));
    let tmp_path: PathBuf = parent.join(tmp_name);

    let tmp_wallet = xcr_wallet::WalletFile::with_passphrase(&tmp_path, pin.clone());
    if let Err(e) = xcr_wallet::save_wallet_seed(&tmp_wallet, seed) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    let mut sealed = match xcr_secrets::read_owner_only_file(&tmp_path) {
        Ok(bytes) => {
            let _ = fs::remove_file(&tmp_path);
            bytes
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
    };
    // Safety guardrail: archive the replaced encrypted wallet file to an owner-only
    // timestamped `.bak.<unix>` copy before overwriting, so an accidental replace never
    // destroys the prior sealed keystore irrecoverably.
    if let Ok(mut existing_sealed) = xcr_secrets::read_owner_only_file(path) {
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u64, |d| d.as_secs());
        let mut bak_name = std::ffi::OsString::from(file_name);
        bak_name.push(format!(".bak.{unix_secs}"));
        let mut bak_path: PathBuf = parent.join(&bak_name);
        if bak_path.exists() {
            let mut bak_nonce = [0u8; 4];
            xcr_crypto::os_random_fill(&mut bak_nonce);
            bak_name.push(format!(".{:08x}", u32::from_le_bytes(bak_nonce)));
            bak_path = parent.join(&bak_name);
        }
        let _ = xcr_secrets::write_owner_only_file(&bak_path, &existing_sealed);
        xcr_secrets::zeroize_vec(&mut existing_sealed);
    }

    let write_res = xcr_secrets::write_owner_only_file(path, &sealed);
    xcr_secrets::zeroize_vec(&mut sealed);
    write_res.map_err(|e| e.to_string())
}

/// Payable address, shielded-pool `address/shielded:...` URI (`20 HIGH-02`), compact
/// `xcrsid1_...` stealth short code, full stealth URI, and `@handle.xcr`.
#[derive(Clone, Debug)]
pub struct ReceiveInfo {
    pub address: String,
    pub shielded: Option<String>,
    pub stealth: Option<String>,
    pub short_code: Option<String>,
    pub handle: Option<String>,
}

fn link_initial_wallet_pay_to_if_unclaimed(
    layout: &Layout,
    slug: &str,
    master_seed: &[u8; 32],
) -> Result<(), String> {
    if !reward_target_unclaimed(layout) {
        return Ok(());
    }
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed, network);
    let pk = xcr_sdk::account_keypair(keys.as_bytes()).public_key();
    write_pay_to_with_owner(layout, slug, &pk)?;
    if network == NetworkProfile::TestnetBeta && layout.auto_cutover_to_mainnet() {
        let mainnet_keys =
            xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed, NetworkProfile::Mainnet);
        let mainnet_pk = xcr_sdk::account_keypair(mainnet_keys.as_bytes()).public_key();
        let mainnet_owner = format!(
            "{slug}\t{}\n",
            xcr_crypto::format_payable_address(&mainnet_pk.to_address())
        );
        xcr_console_node::stage_mainnet_pay_to(
            &layout.node_dir(),
            &pay_to_bytes(&mainnet_pk),
            Some(&mainnet_owner),
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    }
    Ok(())
}

/// Saves a new wallet in the active profile path sealed with `pin`, automatically linking
/// `node/pay_to.pub` when creating the initial wallet on this machine.
/// `replace` must be set to overwrite a file that is already there.
pub fn create_wallet(layout: &Layout, pin: &str, replace: bool) -> Result<NewWallet, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let had_any_wallet = any_wallet_exists(layout);
    let slug = active_profile_name(layout);
    let path = active_wallet_path(layout);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    if (wallet_present(&path) || wallet_present(&watch_path)) && !replace {
        return Err(
            "A wallet already exists. It was left as it is. Restore is not required.".to_owned(),
        );
    }
    let mut raw_seed = xcr_sdk::new_master_seed();
    let seed = ZeroizingSeed::new(raw_seed);
    xcr_secrets::zeroize_bytes(&mut raw_seed);

    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    let replacing_existing = wallet_present(&path) || wallet_present(&watch_path);
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if replacing_existing {
        WalletSessionService::new(&path, layout.network_profile())
            .wipe_all_sidecars_and_profile_state(layout, &slug)
            .map_err(|e| e.to_string())?;
    }
    crate::watch_only::remove_watch_sidecars(&path)?;
    record_new_wallet_birthday_epoch(layout, &path, &passphrase)?;
    if !had_any_wallet {
        link_initial_wallet_pay_to_if_unclaimed(layout, &slug, seed.as_bytes())?;
    }
    let words = xcr_sdk::encode_mnemonic_24(seed.as_bytes());
    let card = xcr_sdk::format_backup_card_24(seed.as_bytes());
    let note = register_note_with_seed(layout, &seed);
    let receive = receive_address_with_seed(layout, &seed, SlotRole::Alone)?;
    Ok(NewWallet {
        words,
        card,
        address: receive.address,
        stealth: receive.stealth,
        short_code: receive.short_code,
        handle: receive.handle,
        note,
    })
}

/// Creates a named or handle-first wallet profile (`wallets/<slug>.wallet`), switches the active
/// profile to it, records `<wallet_path>.pending_handle` owner-only when `desired_handle` is given,
/// and automatically links `node/pay_to.pub` when creating the first unclaimed wallet on this machine.
pub fn create_profile_wallet(
    layout: &Layout,
    desired_handle: Option<&str>,
    pin: &str,
    replace: bool,
) -> Result<NewWallet, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;

    let normalized_handle = match desired_handle.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(xcr_sdk::normalize_xcr_handle(raw).ok_or_else(|| {
            "Invalid @handle.xcr. Use 3-24 lowercase letters, digits, hyphens, or underscores."
                .to_owned()
        })?),
        None => None,
    };

    let had_any_wallet = any_wallet_exists(layout);
    let slug = match &normalized_handle {
        Some(norm) => normalize_profile_slug(norm)?,
        None => active_profile_name(layout),
    };
    let path = profile_wallet_path(layout, &slug);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }

    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    let replacing_existing = wallet_present(&path) || wallet_present(&watch_path);
    if replacing_existing && !replace {
        return Err(format!(
            "A wallet already exists for profile '{slug}'. It was left as it is."
        ));
    }

    let mut raw_seed = xcr_sdk::new_master_seed();
    let seed = ZeroizingSeed::new(raw_seed);
    xcr_secrets::zeroize_bytes(&mut raw_seed);

    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if replacing_existing {
        WalletSessionService::new(&path, layout.network_profile())
            .wipe_all_sidecars_and_profile_state(layout, &slug)
            .map_err(|e| e.to_string())?;
        crate::watch_only::remove_watch_sidecars(&path)?;
    }
    record_new_wallet_birthday_epoch(layout, &path, &passphrase)?;

    let words = xcr_sdk::encode_mnemonic_24(seed.as_bytes());
    let card = xcr_sdk::format_backup_card_24(seed.as_bytes());

    if slug != DEFAULT_PROFILE || normalized_handle.is_some() {
        write_active_profile(layout, &slug)?;
    }

    if let Some(ref norm) = normalized_handle {
        save_pending_handle(&path, norm)?;
    }
    if !had_any_wallet {
        link_initial_wallet_pay_to_if_unclaimed(layout, &slug, seed.as_bytes())?;
    }

    let note = register_note_with_seed(layout, &seed);
    let receive = receive_address_with_seed(layout, &seed, SlotRole::Alone)?;
    Ok(NewWallet {
        words,
        card,
        address: receive.address,
        stealth: receive.stealth,
        short_code: receive.short_code,
        handle: receive.handle,
        note,
    })
}

/// Restores a wallet from 24 words into the active profile and seals it with `pin`.
/// An existing file is kept unless `replace` is set.
pub fn restore_wallet(
    layout: &Layout,
    words: &str,
    pin: &str,
    replace: bool,
) -> Result<ReceiveInfo, String> {
    parse_pin(pin)?;
    let mut raw_seed = xcr_sdk::decode_mnemonic_24(words).map_err(|e| e.to_string())?;
    let seed = ZeroizingSeed::new(raw_seed);
    xcr_secrets::zeroize_bytes(&mut raw_seed);
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let had_any_wallet = any_wallet_exists(layout);
    let slug = active_profile_name(layout);
    let path = active_wallet_path(layout);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    let replacing_existing = wallet_present(&path) || wallet_present(&watch_path);
    if replacing_existing && !replace {
        return Err("A wallet already exists. It was left as it is.".to_owned());
    }
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if replacing_existing {
        WalletSessionService::new(&path, layout.network_profile())
            .wipe_all_sidecars_and_profile_state(layout, &slug)
            .map_err(|e| e.to_string())?;
    }
    crate::watch_only::remove_watch_sidecars(&path)?;
    if !had_any_wallet {
        link_initial_wallet_pay_to_if_unclaimed(layout, &slug, seed.as_bytes())?;
    }
    receive_address_with_seed(layout, &seed, SlotRole::Alone)
}

/// Unlocks the active full spending wallet ONCE via Argon2id
/// ([`WalletSessionService::unlock`]), returning
/// `(master_seed, role, formatted_payable_address, account_address)` so interactive TUI sessions
/// can cache the unlocked seed in memory without re-running Argon2id on background ticks (`C3`).
///
/// If this is the sole primary `default` wallet on the machine and `node/pay_to.pub` is still
/// unclaimed (e.g. a wallet created before default auto-linking or across a fresh Mainnet
/// cutover), links `node/pay_to.pub` to it automatically without touching decoy sessions (`HI-30`)
/// or multi-profile setups.
pub fn unlock_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(ZeroizingSeed, SlotRole, String, Address), String> {
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let address = session.account_address();
    let master = ZeroizingSeed::new(*session.master_seed());
    if !session.is_decoy()
        && reward_target_unclaimed(layout)
        && active_profile_name(layout) == DEFAULT_PROFILE
        && crate::profiles::list_wallet_profiles(layout)
            .iter()
            .all(|p| p == DEFAULT_PROFILE)
        && xcr_sdk::account_keypair(session.network_seed())
            .public_key()
            .to_address()
            == address
    {
        let _ = link_initial_wallet_pay_to_if_unclaimed(layout, DEFAULT_PROFILE, master.as_bytes());
    }
    Ok((
        master,
        session.role(),
        xcr_crypto::format_payable_address(&address),
        address,
    ))
}

/// Zero-Argon2id cached-session variant of [`receive_address`] (`C3` & `H3`).
///
/// Under a duress PIN (`role.is_decoy()`), never reads, exposes, or promotes the real wallet's
/// `.pending_handle` / `.claimed_handle` / `.accountbinding` sidecars.
pub fn receive_address_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<ReceiveInfo, String> {
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let mut session = svc.session_from_master_seed(master_seed, role);
    let account_addr = session.account_address();
    let address = xcr_crypto::format_payable_address(&account_addr);
    let shielded = Some(session.pool_engine().shielded_address_uri());
    let meta = session.stealth_engine().stealth_meta_address();
    let short_code = Some(meta.short_code());
    let stealth = Some(meta.to_uri());

    if let Ok(addr) = xcr_console_node::local_rpc(layout) {
        let _ = session.stealth_engine().publish_stealth_address(addr);
        if let Some(pending) = read_pending_handle_norm_for_role(&wallet_path, role)
            && let Ok(NodeRpcResponse::HandleResolution {
                found: true, owner, ..
            }) = xcr_wallet::cli_resolve_onchain_handle(&pending, addr)
            && owner == account_addr
        {
            let _ = promote_pending_handle_for_role(&wallet_path, &pending, role);
        }
    }

    let handle = read_wallet_handle_display_for_role(&wallet_path, role);
    Ok(ReceiveInfo {
        address,
        shielded,
        stealth,
        short_code,
        handle,
    })
}

/// Derives the payable address, shielded-pool `address/shielded:...` URI, compact `xcrsid1_...`
/// stealth short code, full stealth URI, and any owned/pending `@handle.xcr`. Best-effort
/// publishes the stealth short code to the local node directory when the node is running; works
/// 100% offline otherwise.
///
/// Under a duress PIN (`SlotRole::Decoy`), real handle sidecars are never read or modified (`H3`).
pub fn receive_address(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<ReceiveInfo, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        let desc = crate::watch_only::load_active_watch_descriptor(layout)?;
        let address = xcr_crypto::format_payable_address(&desc.account_address);
        let meta = desc.stealth_view_key.meta_address();
        let short_code = Some(meta.short_code());
        let stealth = Some(meta.to_uri());
        if let Ok(addr) = xcr_console_node::local_rpc(layout) {
            let _ = WalletSessionService::rpc_call_bounded(
                addr,
                &NodeRpcRequest::PublishStealthAddress {
                    meta_bytes: meta.to_bytes(),
                },
                Duration::from_millis(1_200),
            );
        }
        let handle = read_wallet_handle_display(&active_wallet_path(layout))
            .or_else(|| desc.display_handle());
        return Ok(ReceiveInfo {
            address,
            shielded: None,
            stealth,
            short_code,
            handle,
        });
    }

    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let master = ZeroizingSeed::new(*session.master_seed());
    receive_address_with_seed(layout, &master, session.role())
}

/// Returns `(formatted_payable_address, Address, SlotRole)` from one single Argon2id unlock of
/// the active wallet (`H3`).
pub fn account_identity_with_role(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, Address, SlotRole), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        let desc = crate::watch_only::load_active_watch_descriptor(layout)?;
        return Ok((
            xcr_crypto::format_payable_address(&desc.account_address),
            desc.account_address,
            SlotRole::Alone,
        ));
    }
    let (_master, role, formatted, address) = unlock_active_wallet(layout, pin)?;
    Ok((formatted, address, role))
}

/// Returns `(formatted_payable_address, Address)` from one single Argon2id unlock of the active wallet.
pub fn account_identity(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, Address), String> {
    let (formatted, address, _role) = account_identity_with_role(layout, pin)?;
    Ok((formatted, address))
}

/// Queries the account balance from the local node, automatically scans & submits claims for any
/// incoming `StealthUtxo`s belonging to this wallet using monotonic cursor pagination (`C3`), and
/// auto-registers any pending `@handle.xcr` once the wallet holds sufficient balance
/// (`registration_fee_for_handle + MIN_BASE_FEE_BITS`).
///
/// Unlocks the wallet ONCE via [`xcr_wallet::load_master_seed_with_role_zeroizing`] (`C3`, `H3`).
pub fn balance_line(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    balance_line_unlock_once(layout, pin, true)
}

/// Passive balance & incoming stealth scan used by background TUI polling: unlocks the wallet ONCE
/// (`C3`), claims incoming `StealthUtxo`s via cursor pagination (`cli_scan_and_claim_stealth_v2_since`),
/// and promotes already-registered handles on-chain without ever silently spending XCR to submit
/// a new `@handle.xcr` registration transaction.
pub fn balance_line_passive(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    balance_line_unlock_once(layout, pin, false)
}

/// Zero-Argon2id cached-session variant of [`balance_line`], taking a pre-unlocked master seed and
/// [`SlotRole`] (`C3` & `H3`).
pub fn balance_line_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<String, String> {
    balance_line_with_seed_inner(layout, master_seed, role, true)
}

/// Zero-Argon2id cached-session variant of [`balance_line_passive`], taking a pre-unlocked master
/// seed and [`SlotRole`] (`C3` & `H3`). Performs ZERO Argon2id derivations and uses monotonic
/// cursor pagination (`cli_scan_and_claim_stealth_v2_since`), eliminating both the 30-second
/// Argon2id CPU spike and the page-0 global stealth scan storm.
pub fn balance_line_passive_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<String, String> {
    balance_line_with_seed_inner(layout, master_seed, role, false)
}

fn balance_line_unlock_once(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    allow_handle_spend: bool,
) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return crate::watch_only::watch_only_balance_line(layout, addr);
    }
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let master = ZeroizingSeed::new(*session.master_seed());
    balance_line_with_seed_at(layout, &master, session.role(), addr, allow_handle_spend)
}

fn balance_line_with_seed_inner(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    allow_handle_spend: bool,
) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return crate::watch_only::watch_only_balance_line(layout, addr);
    }
    balance_line_with_seed_at(layout, master_seed, role, addr, allow_handle_spend)
}

fn balance_line_with_seed_at(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    addr: SocketAddr,
    allow_handle_spend: bool,
) -> Result<String, String> {
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let network = svc.network();
    let session = svc.session_from_master_seed(master_seed, role);
    let account_addr = session.account_address();

    let mut response = xcr_p2p::rpc_call(
        addr,
        &NodeRpcRequest::GetAccount {
            address: account_addr,
        },
        Duration::from_secs(5),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let scan = scan_and_claim_stealth_for_wallet(
        &wallet_path,
        network,
        session.network_seed(),
        role,
        addr,
        None,
    )
    .unwrap_or(PassiveStealthScan {
        scanned: 0,
        next_seq: 0,
        pending_bits: 0,
        settled_bits: 0,
        updated_balance: None,
    });

    if let Some(new_bal) = scan.updated_balance
        && let NodeRpcResponse::AccountInfo {
            ref mut found,
            ref mut balance,
            ..
        } = response
    {
        *found = true;
        *balance = new_bal;
    }

    if let NodeRpcResponse::AccountInfo {
        found: true,
        balance,
        ..
    } = response
    {
        maybe_auto_claim_pending_handle(
            &wallet_path,
            network,
            session.network_seed(),
            role,
            account_addr,
            balance,
            addr,
            allow_handle_spend,
        );
    }

    drop(session);

    // Best-effort scan the shielded pool (`pq_pool`, `20 HIGH-02`) so auto-shielded funds on
    // Mainnet are ALWAYS visible alongside the public Account and Stealth V3 balances.
    let shielded_bits = scan_shielded_pool_bits_with_seed(layout, master_seed, role).unwrap_or(0);

    Ok(format_balance_with_pool_and_stealth(
        network,
        response,
        shielded_bits,
        scan.pending_bits,
        scan.settled_bits,
    ))
}

/// Zero-Argon2id cached-session shielded-pool balance scan used by both `balance_line` and
/// background TUI telemetry polling so Mainnet recipients holding shielded pool notes always see
/// their real combined balance (`Shielded Pool + Public Account + Pending Stealth`).
pub fn scan_shielded_pool_bits_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Option<u128> {
    let addr = xcr_console_node::local_rpc(layout).ok()?;
    let session =
        WalletSessionService::for_layout(layout).session_from_master_seed(master_seed, role);
    session
        .pool_engine()
        .scan_with_options(addr, &PoolScanOptions::standard())
        .ok()
        .map(|view| view.unspent_value())
}

/// Scans and claims incoming stealth outputs for the active wallet using a pre-unlocked master
/// seed, [`SlotRole`], and monotonic sequence cursor pagination via
/// [`xcr_wallet::stealth::cli_scan_and_claim_stealth_v2_since`] (`C3`).
///
/// - When `from_seq` is `None`:
///   - Real wallets (`!role.is_decoy()`) resume from and persist the owner-only
///     `<wallet>.stealthcursor` sidecar (`H7`).
///   - Duress decoy sessions (`role.is_decoy()`) use an in-memory cursor and NEVER read or write
///     `<wallet>.stealthcursor` or `<wallet>.history` on disk (`H3`).
/// - When `from_seq` is `Some(seq)`: starts from `seq` and returns `next_seq` without mutating
///   any persisted cursor.
pub fn scan_and_claim_passive_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    from_seq: Option<u64>,
) -> Result<PassiveStealthScan, String> {
    let addr = require_node_for_wallet(layout)?;
    let wallet_path = active_wallet_path(layout);
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    scan_and_claim_stealth_for_wallet(&wallet_path, network, keys.as_bytes(), role, addr, from_seq)
}

/// Sends `amount` (a decimal XCR string) to `to`. `memo` may be empty.
///
/// Supports:
/// - Shielded-pool `address/shielded:...` destinations (via `private_default::cli_pay`);
/// - Compact `xcrsid1_...` stealth short codes, `@handle.xcr` handles, and `address/private:...`
///   stealth URIs (via 1-RTT 672-byte Bulletproof + ML-KEM-768 stealth payment);
/// - Public `address:...` accounts (explicitly opted-in via `--public` / `allow_public: true` or
///   a `public:` prefix in TUI when shielded-pool deposits are open, or via zero-fee
///   `cli_free_transfer` when pool deposits are closed).
pub fn send_payment(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount: &str,
    memo: &str,
) -> Result<String, String> {
    send_payment_with_choice(layout, pin, to, amount, memo, false)
}

/// Same as [`send_payment`], with an explicit `allow_public` (`--public`) opt-in for paying a
/// public `address:...` when shielded-pool deposits are open (`20 HIGH-02`).
///
/// Refused receipts, node errors, and unexpected non-receipt replies ALWAYS return `Err(...)`
/// (`18 M-07`).
pub fn send_payment_with_choice(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount: &str,
    memo: &str,
    allow_public: bool,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    if to.chars().any(is_unsafe_terminal_char)
        || amount.chars().any(is_unsafe_terminal_char)
        || memo.chars().any(is_unsafe_terminal_char)
    {
        return Err(
            "Payment fields cannot contain control, BiDi, or hidden formatting characters."
                .to_owned(),
        );
    }
    let raw_trimmed = to.trim();
    let (explicit_public, trimmed) = if let Some(rest) = raw_trimmed.strip_prefix("public:") {
        (true, rest.trim())
    } else {
        (allow_public, raw_trimmed)
    };
    if trimmed.is_empty() {
        return Err(
            "Enter a recipient address/shielded:..., @handle.xcr, xcrsid1_..., or address:... (use --public or public: prefix for explicit public sends)."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let amount = xcr_sdk::parse_decimal_xcr(amount)
        .ok_or_else(|| "Could not read that amount. Use a number such as 1.50.".to_owned())?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();

    // 1. Public `address:...` routing.
    // Fail closed on RPC error so a transient node fault never silently downgrades privacy.
    if xcr_crypto::parse_payable_address(trimmed).is_some() {
        let pool_open = xcr_wallet::private_default::cli_node_epoch(addr)
            .map(|ep| xcr_wallet::private_default::pool_deposits_open(network, ep))
            .map_err(|e| {
                format!(
                    "Could not verify shielded-pool status with the local node (refusing public fallback): {}",
                    sanitize_terminal_text(&e.to_string())
                )
            })?;
        if !pool_open {
            return send_public_free_transfer_for_wallet(
                &svc, &wallet, pin, trimmed, amount, memo, addr,
            );
        }
        if !explicit_public {
            return Err(
                "Payments are private by default on Mainnet: ask the recipient for their address/shielded:..., @handle.xcr, or xcrsid1_... code — or explicitly opt in to a public transfer with `--public` (CLI) or `public:<address:...>` (TUI)."
                    .to_owned(),
            );
        }
        let session = svc.unlock(pin)?;
        let sent = svc
            .run_legacy_cli(|| {
                if !session.is_decoy() {
                    xcr_wallet::register_active_account_wallet_for_network(
                        session.network_seed(),
                        wallet.path().to_path_buf(),
                        network,
                    );
                }
                xcr_wallet::private_default::cli_pay(
                    &wallet,
                    trimmed,
                    amount,
                    memo,
                    DEFAULT_TX_FEE,
                    addr,
                    PayChoice::Public,
                )
            })
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        return sent_result(&sent);
    }

    // 2. Shielded-pool (`address/shielded:...`) routing:
    if xcr_wallet::private_default::is_private_address(trimmed) {
        if explicit_public {
            return Err(
                "A shielded address (address/shielded:...) can only be paid privately; omit --public."
                    .to_owned(),
            );
        }
        let session = svc.unlock(pin)?;
        let sent = svc
            .run_legacy_cli(|| {
                if !session.is_decoy() {
                    xcr_wallet::register_active_account_wallet_for_network(
                        session.network_seed(),
                        wallet.path().to_path_buf(),
                        network,
                    );
                }
                xcr_wallet::private_default::cli_pay(
                    &wallet,
                    trimmed,
                    amount,
                    memo,
                    DEFAULT_TX_FEE,
                    addr,
                    PayChoice::Default,
                )
            })
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        return sent_result(&sent);
    }

    // 3. Stealth short codes (`xcrsid1_...`), `@handle.xcr`, `address/private:...`, and `xcr:` URIs:
    // Routes arbitrary `u128` amounts (`> u64::MAX` via compact zero-range-proof `FastTransfer`,
    // `[S5-M1]`), honors rotated `<wallet>.accountbinding` (`SLH-DSA-256s` `0x07`, `[S5-E5]`),
    // isolates `SlotRole::Decoy`, and surfaces `AnnounceStealthOutputV3` errors (`[S5-H6]`).
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::transfers::cli_send_stealth_payment_u128(
                &wallet,
                trimmed.as_bytes(),
                amount,
                DEFAULT_TX_FEE,
                memo,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    match resp {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {
            if amount.bits() > u128::from(u64::MAX) {
                Ok(format!("Sent privately ({}).", format_exact_xcr(amount)))
            } else {
                Ok("Sent privately.".to_owned())
            }
        }
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(refusal(&message)),
        _ => Err("The node answered, but the payment result was not a receipt.".to_owned()),
    }
}

/// Sends a zero-fee public `FreeDailyTransfer` when shielded-pool deposits are closed (`!pool_open`,
/// `S1-16`), registering any non-decoy wallet's rotated `.accountbinding` explicitly via
/// [`xcr_wallet::register_active_account_wallet_for_network`] and invoking wallet-file-aware
/// [`xcr_wallet::cli_free_transfer`] so rotated accounts sign with their active keypair (never the
/// revoked genesis key) and `SlotRole::Decoy` stays isolated.
fn send_public_free_transfer_for_wallet(
    svc: &WalletSessionService,
    wallet: &xcr_wallet::WalletFile,
    pin: &ZeroizingPassphrase,
    recipient: &str,
    amount: Amount,
    memo: &str,
    addr: SocketAddr,
) -> Result<String, String> {
    let network = svc.network();
    let session = svc.unlock(pin)?;
    if !session.is_decoy() {
        xcr_wallet::register_active_account_wallet_for_network(
            session.network_seed(),
            wallet.path().to_path_buf(),
            network,
        );
    }
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::cli_free_transfer(wallet, recipient, amount, now_unix(), addr)
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        } => {
            append_history_dedup(
                wallet.path(),
                network,
                session.network_seed(),
                session.role(),
                "sent",
                amount,
                &contract_id.to_hex(),
                memo.trim(),
            )?;
            Ok(format!(
                "Sent publicly ({}, {} fee).",
                format_exact_xcr(amount),
                format_exact_xcr(Amount::ZERO)
            ))
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(refusal(&message)),
        _ => Err("The node answered, but the payment result was not a receipt.".to_owned()),
    }
}

/// Sends a compact zero-range-proof stealth payment of arbitrary `u128` amount signed under an
/// explicit [`RotatedAccountBinding`] (e.g. a post-lattice `SLH-DSA-256s` `0x07` rotated account,
/// `[S5-E5]`, `[S5-M1]`) via [`xcr_wallet::transfers::cli_send_compact_fast_payment_for_account`].
///
/// Enforces watch-only refusal, terminal BiDi/control-char filtering, `SlotRole::Decoy` isolation,
/// and surfaces `AnnounceStealthOutputV3` errors (`[S5-H6]`).
pub fn send_compact_payment_for_account(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    binding: &RotatedAccountBinding,
    to: &str,
    amount: &str,
    memo: &str,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    if to.chars().any(is_unsafe_terminal_char)
        || amount.chars().any(is_unsafe_terminal_char)
        || memo.chars().any(is_unsafe_terminal_char)
    {
        return Err(
            "Payment fields cannot contain control, BiDi, or hidden formatting characters."
                .to_owned(),
        );
    }
    let trimmed = to.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter a recipient address, @handle.xcr, or xcrsid1_... short code.".to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let amount = xcr_sdk::parse_decimal_xcr(amount)
        .ok_or_else(|| "Could not read that amount. Use a number such as 1.50.".to_owned())?;
    let svc = WalletSessionService::for_layout(layout);
    let _session = svc.unlock(pin)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::transfers::cli_send_compact_fast_payment_for_account(
                &wallet,
                binding,
                trimmed.as_bytes(),
                amount,
                DEFAULT_TX_FEE,
                memo,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    match resp {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(format!(
            "Sent privately ({}, {}).",
            format_exact_xcr(amount),
            format_signature_scheme(binding.active_scheme)
        )),
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(refusal(&message)),
        _ => Err("The node answered, but the payment result was not a receipt.".to_owned()),
    }
}

// ============================================================================================== //
// Post-Lattice `SLH-DSA-256s` (`0x07`) Rotation & Hash-Based Escape Recovery (`[S5-E5]`)         //
// ============================================================================================== //

fn resolve_target_spending_wallet(
    layout: &Layout,
    current_wallet: &xcr_wallet::WalletFile,
    target_profile: Option<(&str, &ZeroizingPassphrase)>,
) -> Result<xcr_wallet::WalletFile, String> {
    let Some((raw_profile, target_pin)) = target_profile else {
        return Ok(current_wallet.clone());
    };
    let slug = normalize_profile_slug(raw_profile)?;
    let path = profile_wallet_path(layout, &slug);
    if crate::watch_only::is_wallet_path_watch_only(&path) {
        return Err(format!(
            "Target profile '{slug}' is watch-only and holds zero spending keys."
        ));
    }
    if !wallet_present(&path) {
        return Err(format!(
            "Target profile '{slug}' does not have a wallet yet. Create it first."
        ));
    }
    if parse_unlock_secret(target_pin.as_str()).is_err() {
        return Err(PIN_REFUSED.to_owned());
    }
    let target_wallet = xcr_wallet::WalletFile::with_passphrase(path, target_pin.clone());
    let (_master, _target_role) = xcr_wallet::load_master_seed_with_role_zeroizing(&target_wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    Ok(target_wallet)
}

/// Rotates the active wallet's account to NIST Level-5 post-lattice **`SLH-DSA-256s` (`0x07`)**
/// via [`xcr_wallet::key_change::cli_rotate_account_to_slh_dsa_256s`] (`[S5-E5]`).
///
/// - When `target_profile` is `None`, rotates in-place onto the active wallet's domain-separated
///   `SLH-DSA-256s` keypair and persists `<wallet>.accountbinding` (isolated via `SidecarScope`).
/// - When `target_profile` is `Some((profile_name, target_pin))`, rotates ownership onto that
///   existing spending profile wallet and persists `<target>.accountbinding`.
/// - Enforces watch-only refusal and strict `SlotRole::Decoy` sidecar isolation (`H3`, `HI-30`).
pub fn rotate_account_to_slh_dsa_256s(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    target_profile: Option<(&str, &ZeroizingPassphrase)>,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let current_wallet = open_wallet_for_layout(layout, pin)?;
    let (_master, _role) = xcr_wallet::load_master_seed_with_role_zeroizing(&current_wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    let target_wallet = resolve_target_spending_wallet(layout, &current_wallet, target_profile)?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::key_change::cli_rotate_account_to_slh_dsa_256s(
                &current_wallet,
                &target_wallet,
                None,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok("Account rotated to SLH-DSA-256s (0x07). Binding saved.".to_owned())
            } else {
                Ok(format!("Account rotated to SLH-DSA-256s (0x07): {clean}"))
            }
        }
        NodeRpcResponse::ContractPending { .. } => {
            Ok("SLH-DSA-256s (0x07) key rotation queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Key rotation refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during key rotation.".to_owned()),
    }
}

/// Synchronizes the active wallet's on-chain [`RotatedAccountBinding`] (`GetKeyRecord`) and
/// refreshes `<wallet>.accountbinding` when rotated (`[S5-E5]`).
///
/// Under `SlotRole::Decoy`, never reads or writes the real wallet's `<wallet>.accountbinding`
/// sidecar (`H3`).
pub fn sync_account_binding(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<RotatedAccountBinding, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let sidecar_wallet = session.primary_wallet_path();
    svc.run_legacy_cli(|| {
        xcr_wallet::key_change::resolve_account_binding(
            sidecar_wallet,
            session.network_seed(),
            None,
            addr,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Registers the century-hardened **`FORS-SHAKE256-32x8`** hash-based escape key for the active
/// wallet via [`xcr_wallet::key_change::cli_register_escape_key_shake256`] (`[S5-E5]`).
///
/// When `escape_signed_only` is `true`, future key rotations must be authorized via
/// [`rotate_account_with_escape_key`]. Enforces watch-only refusal and `SlotRole::Decoy` isolation.
pub fn register_escape_key_shake256(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    escape_signed_only: bool,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (_master, _role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::key_change::cli_register_escape_key_shake256(
                &wallet,
                escape_signed_only,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let mode = if escape_signed_only {
                "escape-signed-only mode enabled"
            } else {
                "standard + escape rotation enabled"
            };
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok(format!("Registered FORS-SHAKE256 escape key ({mode})."))
            } else {
                Ok(format!(
                    "Registered FORS-SHAKE256 escape key ({mode}): {clean}"
                ))
            }
        }
        NodeRpcResponse::ContractPending { .. } => {
            Ok("FORS-SHAKE256 escape key registration queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Escape key registration refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during escape key registration.".to_owned()),
    }
}

/// Rotates an account (including `--escape-only` accounts, eliminating `[S5-E5]` lockout!) using
/// the active wallet's registered hash-based FORS escape key (`FORS-SHAKE256` or legacy
/// `FORS-SHA256`) to `new_scheme` (e.g. `SignatureScheme::SlhDsa256s` `0x07`).
///
/// Persists `<target>.accountbinding` when accepted. Enforces watch-only refusal and
/// `SlotRole::Decoy` isolation.
pub fn rotate_account_with_escape_key(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    target_profile: Option<(&str, &ZeroizingPassphrase)>,
    new_scheme: SignatureScheme,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let escape_wallet = open_wallet_for_layout(layout, pin)?;
    let (_master, _role) = xcr_wallet::load_master_seed_with_role_zeroizing(&escape_wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    let target_wallet = resolve_target_spending_wallet(layout, &escape_wallet, target_profile)?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::key_change::cli_rotate_account_with_escape_key(
                &escape_wallet,
                &target_wallet,
                None,
                new_scheme,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let scheme_label = format_signature_scheme(new_scheme);
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok(format!(
                    "Account rotated via escape key to {scheme_label}. Binding saved."
                ))
            } else {
                Ok(format!(
                    "Account rotated via escape key to {scheme_label}: {clean}"
                ))
            }
        }
        NodeRpcResponse::ContractPending { .. } => Ok(format!(
            "Escape-key rotation to {scheme_label} queued — settles next epoch."
        )),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Escape key rotation refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during escape key rotation.".to_owned()),
    }
}

/// Replaces the active wallet's registered hash-based FORS escape key with `new_profile`'s
/// FORS escape key (`FORS-SHAKE256-32x8` when `use_shake256 == true`, or `FORS-SHA256` when
/// `false`) via `NodeRpcRequest::ReplaceEscapeKey` (RPC tag `216`, `C-30`), delegating 100% to
/// [`xcr_wallet::key_change::cli_replace_escape_key_with_suite`].
///
/// Enforces watch-only refusal and strict `SlotRole::Decoy` isolation on both source and target
/// profiles.
pub fn replace_escape_key(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    new_profile: &str,
    new_pin: &ZeroizingPassphrase,
    use_shake256: bool,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let old_wallet = open_wallet_for_layout(layout, pin)?;
    let (_master, _role) = xcr_wallet::load_master_seed_with_role_zeroizing(&old_wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    let new_wallet =
        resolve_target_spending_wallet(layout, &old_wallet, Some((new_profile, new_pin)))?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::key_change::cli_replace_escape_key_with_suite(
                &old_wallet,
                &new_wallet,
                None,
                use_shake256,
                None,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let suite_label = if use_shake256 {
        "FORS-SHAKE256-32x8"
    } else {
        "FORS-SHA256"
    };
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok(format!(
                    "Replaced account escape key with {suite_label} key from profile '{}'.",
                    sanitize_terminal_text(new_profile)
                ))
            } else {
                Ok(format!(
                    "Replaced account escape key ({suite_label}): {clean}"
                ))
            }
        }
        NodeRpcResponse::ContractPending { .. } => Ok(format!(
            "Escape-key replacement ({suite_label}) queued — settles next epoch."
        )),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Escape key replacement refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during escape key replacement.".to_owned()),
    }
}

// ============================================================================================== //
// `StatelessGuardianKey` (`SLH-DSA-256s`) & Legacy WOTS+ Low-Leaf Warnings (`[S5-C4]`)           //
// ============================================================================================== //

/// Structured guardian status returned by [`guardian_status_summary`] and
/// [`guardian_status_summary_with_seed`] (`[S5-C4]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianStatusSummary {
    pub status: GuardianStatus,
    /// `true` when backed by an unlimited stateless post-quantum [`xcr_sdk::StatelessGuardianKey`]
    /// (`signatures_left == STATELESS_GUARDIAN_UNLIMITED_SIGNATURES`).
    pub is_stateless: bool,
    /// `true` when zero-gap proactive rotation is available (including while `Ready`).
    pub can_rotate_proactively: bool,
    /// `true` when a legacy stateful WOTS+ guardian has `< 100` one-time signatures remaining.
    pub low_signatures_warning: bool,
    pub signatures_left: Option<u32>,
    pub generation: Option<u32>,
    pub active_from_unix: Option<u64>,
    pub summary: String,
}

/// Converts a [`GuardianStatus`] into a human-readable [`GuardianStatusSummary`] surfacing
/// unlimited stateless status, proactive zero-gap rotation availability, and `< 100` WOTS+ leaf
/// warnings (`[S5-C4]`).
pub fn summarize_guardian_status(status: GuardianStatus) -> GuardianStatusSummary {
    let can_rotate_proactively = status.can_rotate_proactively();
    let low_signatures_warning = status.low_signatures_warning();
    let is_stateless = matches!(
        status,
        GuardianStatus::Ready {
            signatures_left: STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
            ..
        }
    );
    let (signatures_left, generation, active_from_unix, summary) = match status {
        GuardianStatus::Unknown => (None, None, None, "Guardian status unknown.".to_owned()),
        GuardianStatus::NoneRegistered => (
            None,
            None,
            None,
            "No guardian key registered yet. Register Stateless SLH-DSA-256s (0x07) for unlimited 1,000-year vault protection.".to_owned(),
        ),
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } if signatures_left == STATELESS_GUARDIAN_UNLIMITED_SIGNATURES => (
            Some(signatures_left),
            Some(generation),
            None,
            format!(
                "Guardian ready (Stateless PQ · gen {generation} · unlimited 1,000-year signing · proactive zero-gap rotation available)."
            ),
        ),
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } if signatures_left < GUARDIAN_LOW_SIGNATURES_WARNING => (
            Some(signatures_left),
            Some(generation),
            None,
            format!(
                "WARNING: Legacy WOTS+ guardian (gen {generation}) has only {signatures_left} one-time signatures left (< {GUARDIAN_LOW_SIGNATURES_WARNING}) — rotate proactively to Stateless SLH-DSA-256s (zero-gap)."
            ),
        ),
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } => (
            Some(signatures_left),
            Some(generation),
            None,
            format!(
                "Legacy WOTS+ guardian ready (gen {generation} · {signatures_left} signatures left · proactive zero-gap upgrade to Stateless SLH-DSA-256s available)."
            ),
        ),
        GuardianStatus::WaitingForThisDevice {
            generation,
            active_from_unix,
        } => (
            None,
            Some(generation),
            Some(active_from_unix),
            format!(
                "Guardian gen {generation} registered on this device — activates at {} (current guardian stays in force with zero gap).",
                xcr_sdk::format_utc_minute(active_from_unix)
            ),
        ),
        GuardianStatus::WaitingFromElsewhere {
            generation,
            active_from_unix,
        } => (
            None,
            Some(generation),
            Some(active_from_unix),
            format!(
                "ALERT: Guardian gen {generation} was registered from another device and activates at {}.",
                xcr_sdk::format_utc_minute(active_from_unix)
            ),
        ),
        GuardianStatus::NotOnThisDevice { generation } => (
            None,
            Some(generation),
            None,
            format!(
                "Guardian gen {generation} was created on another device — register Stateless SLH-DSA-256s here (zero-gap proactive rotation)."
            ),
        ),
        GuardianStatus::UsedUp { generation } => (
            Some(0),
            Some(generation),
            None,
            format!(
                "WARNING: Legacy WOTS+ guardian gen {generation} exhausted all 1,024 signatures — register Stateless SLH-DSA-256s immediately."
            ),
        ),
    };
    GuardianStatusSummary {
        status,
        is_stateless,
        can_rotate_proactively,
        low_signatures_warning,
        signatures_left,
        generation,
        active_from_unix,
        summary: sanitize_terminal_text(&summary),
    }
}

/// Registers (or proactively rotates with zero gap) a stateless post-quantum
/// [`xcr_sdk::StatelessGuardianKey`] (defaulting to NIST Level-5 `SignatureScheme::SlhDsa256s`
/// `0x07`) via [`xcr_wallet::guardian::cli_register_stateless_guardian`] (`[S5-C4]`).
///
/// Enforces watch-only refusal and `SlotRole::Decoy` isolation so decoy sessions never mutate
/// guardian files on disk.
pub fn register_stateless_guardian(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    scheme: Option<SignatureScheme>,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let target_scheme = scheme.unwrap_or(SignatureScheme::SlhDsa256s);
    let network = svc.network();
    let msg = svc
        .run_legacy_cli(|| {
            if !session.is_decoy() {
                xcr_wallet::register_active_account_wallet_for_network(
                    session.network_seed(),
                    wallet.path().to_path_buf(),
                    network,
                );
            }
            xcr_wallet::guardian::cli_register_stateless_guardian(
                &wallet,
                &layout.root,
                target_scheme,
                now_unix(),
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    Ok(sanitize_terminal_text(&msg))
}

/// Signs a vault recovery or emergency cancel authorization using the active guardian key
/// (preferring stateless [`xcr_sdk::StatelessGuardianKey`] with zero WOTS+ leaf state) via
/// [`xcr_wallet::guardian::cli_authorize_stateless_guardian`] (`[S5-C4]`).
pub fn authorize_stateless_guardian(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    message: &[u8],
) -> Result<(PublicKey, Signature), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let network = svc.network();
    svc.run_legacy_cli(|| {
        if !session.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                session.network_seed(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_wallet::guardian::cli_authorize_stateless_guardian(
            &wallet,
            &layout.root,
            message,
            now_unix(),
            addr,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Queries live guardian status for the active wallet, exposing `StatelessGuardianKey` status,
/// proactive zero-gap rotation availability, and `< 100` WOTS+ leaf exhaustion warnings (`[S5-C4]`).
pub fn guardian_status_summary(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<GuardianStatusSummary, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero guardian keys."
                .to_owned(),
        );
    }
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let master = ZeroizingSeed::new(*session.master_seed());
    guardian_status_summary_with_seed(layout, &master, session.role())
}

/// Zero-Argon2id cached-session variant of [`guardian_status_summary`] (`[S5-C4]`, `H3`).
///
/// Under `SlotRole::Decoy`, never inspects the real wallet's `<wallet>.accountbinding` or
/// `guardian/` directory.
pub fn guardian_status_summary_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<GuardianStatusSummary, String> {
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let session = svc.session_from_master_seed(master_seed, role);
    let keys = session.network_seed();
    let genesis_owner = xcr_sdk::account_keypair(keys).address();

    if role.is_decoy() {
        let record = xcr_wallet::guardian::fetch_record(addr, &genesis_owner)
            .map_err(|e| sanitize_terminal_text(&e))?;
        let status = match record {
            None => GuardianStatus::NoneRegistered,
            Some(r) => GuardianStatus::NotOnThisDevice {
                generation: r.generation,
            },
        };
        return Ok(summarize_guardian_status(status));
    }

    let active_owner = session.account_address();
    let net_tag = network_dir_tag(network);
    let now = now_unix();

    if active_owner == genesis_owner {
        let mut ctx = xcr_wallet::payments::PaymentsCtx {
            seed: Some(*keys),
            node: addr,
            dir: &layout.root,
            network: net_tag,
            now_unix: now,
        };
        let mut view = GuardianView::default();
        let res = svc
            .run_legacy_cli(|| xcr_wallet::guardian::run(GuardianAction::Refresh, &ctx, &mut view));
        if let Some(ref mut s) = ctx.seed {
            xcr_secrets::zeroize_bytes(s);
        }
        res.map_err(|e| sanitize_terminal_text(&e))?;
        return Ok(summarize_guardian_status(view.status));
    }

    // Rotated account (`active_owner != genesis_owner`): fetch record for the bound account and
    // inspect matching stateless/WOTS+ keys under `layout.root/guardian/`.
    let record = xcr_wallet::guardian::fetch_record(addr, &active_owner)
        .map_err(|e| sanitize_terminal_text(&e))?;
    let Some(r) = record else {
        return Ok(summarize_guardian_status(GuardianStatus::NoneRegistered));
    };
    let mut ctx = xcr_wallet::payments::PaymentsCtx {
        seed: Some(*keys),
        node: addr,
        dir: &layout.root,
        network: net_tag,
        now_unix: now,
    };
    let s_keys = xcr_wallet::guardian::stateless_keys(&ctx, &active_owner);
    let d_keys = xcr_wallet::guardian::device_keys(&ctx, &active_owner);
    if let Some(ref mut s) = ctx.seed {
        xcr_secrets::zeroize_bytes(s);
    }
    let has_stateless = |root| {
        s_keys.iter().any(|k| k.root == root)
            || [
                SignatureScheme::SlhDsa256s,
                SignatureScheme::HybridSchnorr25519MlDsa65,
                SignatureScheme::HybridMlDsa87,
                SignatureScheme::SlhDsa,
            ]
            .into_iter()
            .any(|scheme| {
                xcr_sdk::StatelessGuardianKey::derive_with_scheme(
                    scheme,
                    keys,
                    &active_owner,
                    r.generation,
                )
                .is_some_and(|k| k.root == root)
                    || r.generation.checked_sub(1).is_some_and(|prev| {
                        xcr_sdk::StatelessGuardianKey::derive_with_scheme(
                            scheme,
                            keys,
                            &active_owner,
                            prev,
                        )
                        .is_some_and(|k| k.root == root)
                    })
            })
    };
    let in_force = r.key_in_force(now);
    let status = if r.is_waiting(now) {
        if has_stateless(r.root) || d_keys.iter().any(|k| k.root == r.root) {
            GuardianStatus::WaitingForThisDevice {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        } else {
            GuardianStatus::WaitingFromElsewhere {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        }
    } else if in_force.is_some_and(has_stateless) {
        GuardianStatus::Ready {
            generation: r.generation,
            signatures_left: STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
        }
    } else if let Some(wots_key) = in_force.and_then(|root| d_keys.iter().find(|k| k.root == root))
    {
        let leaves_path = layout
            .root
            .join("guardian")
            .join(format!("{}-{}", active_owner.short_hex(), net_tag))
            .join("leaves");
        match xcr_sdk::FileLeafStore::open(leaves_path)
            .ok()
            .and_then(|s| s.remaining_signatures(&wots_key.root).ok())
        {
            Some(0) => GuardianStatus::UsedUp {
                generation: r.generation,
            },
            Some(left) => GuardianStatus::Ready {
                generation: r.generation,
                signatures_left: left,
            },
            None => GuardianStatus::NotOnThisDevice {
                generation: r.generation,
            },
        }
    } else {
        GuardianStatus::NotOnThisDevice {
            generation: r.generation,
        }
    };
    Ok(summarize_guardian_status(status))
}

// ============================================================================================== //
// Stealth V4, Streaming Compact Stealth Options, Re-Announce, Birthday & Suite-`0x04` Sync       //
// ============================================================================================== //

/// Derives the active wallet's Year-80 / Year-150 hardened V4 Stealth Meta-Address
/// (`ML-KEM-1024 + SHAKE256 + SLH-DSA-256s` spend root) and its canonical `address/private:...`
/// URI via [`xcr_wallet::stealth::cli_stealth_address_v4`] (`[S5-E3]`, `[S5-E5]`).
pub fn stealth_address_v4(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(StealthMetaAddressV4, String), String> {
    let mut session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let eng = session.stealth_engine();
    Ok((eng.stealth_meta_address_v4(), eng.stealth_uri_v4()))
}

/// Zero-Argon2id cached-session variant of [`stealth_address_v4`], matching
/// [`xcr_wallet::stealth::cli_stealth_address_v4`] bit-for-bit (`[S5-E3]`, `[S5-E5]`).
pub fn stealth_address_v4_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
) -> (StealthMetaAddressV4, String) {
    let mut session = WalletSessionService::for_layout(layout)
        .session_from_master_seed(master_seed, SlotRole::Alone);
    let eng = session.stealth_engine();
    (eng.stealth_meta_address_v4(), eng.stealth_uri_v4())
}

/// Derives the active wallet's watch-only V4 [`StealthViewKeyV4`] (zero spend secrets) via
/// [`WalletSessionService::unlock`] (`[S5-E3]`).
pub fn stealth_view_key_v4(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<StealthViewKeyV4, String> {
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    Ok(xcr_sdk::stealth_keypair_v4(session.network_seed()).view_key())
}

/// Scans (and optionally claims) incoming stealth outputs via streaming 16-byte compact headers
/// (`GetStealthHeadersSince` -> `GetStealthAnnouncementsBySeq`, `[S5-E3]`) through
/// [`xcr_wallet::StealthSyncEngine::scan_and_claim`] (enforcing `MAX_STEALTH_SCAN_PAGES`,
/// pending unclaimed sequence tracking on `claim_matches == false`, rotated `SLH-DSA-256s`
/// account claims, and `SlotRole::Decoy` isolation).
///
/// Automatically supplies the wallet's persisted `birthday_epoch` when `options.birthday_epoch`
/// is `None` (skipped under `SlotRole::Decoy`, `H3`).
pub fn scan_and_claim_stealth_with_options(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    claim_matches: bool,
    options: &StealthScanOptions,
) -> Result<PassiveStealthScan, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) — use watch_only_audit_lines_with_options instead."
                .to_owned(),
        );
    }
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let mut session = svc.unlock(pin)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let mut effective_opts = options.clone();
    if !session.is_decoy()
        && effective_opts.birthday_epoch.is_none()
        && let Ok(Some((birthday_epoch, _))) =
            svc.run_legacy_cli(|| xcr_wallet::pq_wallet::load_wallet_birthday_epoch(&wallet))
        && birthday_epoch > 0
    {
        effective_opts.birthday_epoch = Some(birthday_epoch);
    }
    let (scanned, next_seq, matches) = session
        .stealth_engine()
        .scan_and_claim(addr, claim_matches, &effective_opts)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let mut pending_bits = 0u128;
    let mut settled_bits = 0u128;
    let mut updated_balance = None;
    for (_ota, amt, was_claimed, new_bal, _memo) in matches {
        if was_claimed {
            settled_bits = settled_bits.saturating_add(amt.bits());
            updated_balance = Some(new_bal);
        } else {
            pending_bits = pending_bits.saturating_add(amt.bits());
        }
    }

    Ok(PassiveStealthScan {
        scanned,
        next_seq,
        pending_bits,
        settled_bits,
        updated_balance,
    })
}

/// Explicitly resets the stealth scan cursor (`.stealthcursor` & `.stealthpending`) for the active
/// profile (`[S5-H6]`). Under `SlotRole::Decoy`, never touches the real wallet's on-disk sidecars (`H3`).
pub fn reset_active_stealth_cursor(layout: &Layout, role: SlotRole) -> Result<(), String> {
    WalletSessionService::for_layout(layout).reset_stealth_cursor(role)
}

/// Explicitly re-announces a previously derived V3 stealth output (`AnnounceStealthOutputV3`) to
/// the local node, confirming `AckStealthAnnounce` (`[S5-H6]`).
pub fn reannounce_stealth_output(
    layout: &Layout,
    output_bytes: Vec<u8>,
    encrypted_memo: Vec<u8>,
) -> Result<(), String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    reannounce_stealth_output_at(layout.network_profile(), addr, output_bytes, encrypted_memo)
}

/// Explicitly re-announces a previously derived V3 stealth output (`AnnounceStealthOutputV3`) to
/// `node_addr`, confirming `AckStealthAnnounce` (`[S5-H6]`).
pub fn reannounce_stealth_output_at(
    _network: NetworkProfile,
    node_addr: SocketAddr,
    output_bytes: Vec<u8>,
    encrypted_memo: Vec<u8>,
) -> Result<(), String> {
    xcr_wallet::transfers::cli_reannounce_stealth_output(node_addr, output_bytes, encrypted_memo)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Loads the persisted `(birthday_epoch, start_note_index)` stored inside the active wallet's
/// encrypted segmented `.poolcache` (`[S5-E2]`). Returns `Ok(None)` under `SlotRole::Decoy`.
pub fn wallet_birthday_epoch(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<Option<(u64, u64)>, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| xcr_wallet::pq_wallet::load_wallet_birthday_epoch(&wallet))
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Explicitly records `(birthday_epoch, start_note_index)` inside the active wallet's encrypted
/// segmented `.poolcache` (`[S5-E2]`). No-op under `SlotRole::Decoy`.
pub fn set_active_wallet_birthday_epoch(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    birthday_epoch: u64,
    start_note_index: u64,
) -> Result<(), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| {
            xcr_wallet::pq_wallet::set_wallet_birthday_epoch(
                &wallet,
                birthday_epoch,
                start_note_index,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Requests a Suite `0x04` recursive `VerifiedEpochCheckpoint` from the local node via
/// [`xcr_wallet::node_rpc::fetch_recursive_checkpoint`] (`[S5-E6]`).
pub fn fetch_light_client_checkpoint(
    layout: &Layout,
    from_epoch: u64,
    to_epoch: Option<u64>,
) -> Result<RecursiveCheckpointReply, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    xcr_wallet::node_rpc::fetch_recursive_checkpoint(addr, from_epoch, to_epoch)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Syncs a [`MobileLightClient`] across arbitrary epoch spans (100–1,000 years in `O(1)`
/// `< 100 KiB`) against the local node via Suite `0x04` recursive STARK checkpoint verification
/// ([`xcr_wallet::node_rpc::sync_light_client_via_recursive_checkpoint`], `[S5-E6]`).
pub fn sync_light_client_checkpoint(
    layout: &Layout,
    client: &mut MobileLightClient,
    to_epoch: Option<u64>,
) -> Result<RecursiveCheckpointReply, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    sync_light_client_checkpoint_at(layout.network_profile(), addr, client, to_epoch)
}

/// Variant of [`sync_light_client_checkpoint`] targeting an explicit RPC `node_addr` (`[S5-E6]`).
pub fn sync_light_client_checkpoint_at(
    _network: NetworkProfile,
    node_addr: SocketAddr,
    client: &mut MobileLightClient,
    to_epoch: Option<u64>,
) -> Result<RecursiveCheckpointReply, String> {
    xcr_wallet::node_rpc::sync_light_client_via_recursive_checkpoint(client, node_addr, to_epoch)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Scans the shielded pool for the active wallet with explicit [`PoolScanOptions`] (auto-filling
/// persisted `birthday_epoch` / `birthday_start_index` when unset, `[S5-E2]`, `[S5-C1]`),
/// delegating to [`xcr_wallet::ShieldedPoolEngine::scan_with_options`].
pub fn scan_shielded_pool_with_options(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    options: &PoolScanOptions,
) -> Result<PoolView, String> {
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let mut effective = options.clone();
    if !session.is_decoy()
        && effective.birthday_epoch.is_none()
        && effective.birthday_start_index.is_none()
        && let Ok(Some((ep, idx))) =
            svc.run_legacy_cli(|| xcr_wallet::pq_wallet::load_wallet_birthday_epoch(&wallet))
    {
        if ep > 0 {
            effective.birthday_epoch = Some(ep);
        }
        if idx > 0 {
            effective.birthday_start_index = Some(idx);
        }
    }
    session
        .pool_engine()
        .scan_with_options(addr, &effective)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Consolidates fragmented unspent shielded-pool notes in parallel epoch waves via
/// [`xcr_wallet::ShieldedPoolEngine::consolidate_batched`] (`[S5-C2]`).
pub fn consolidate_shielded_notes_batched(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    target_max_notes: usize,
    batch_size: usize,
) -> Result<(PoolView, ConsolidationBatchReport), String> {
    let addr = require_node_for_wallet(layout)?;
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    session
        .pool_engine()
        .consolidate_batched(DEFAULT_TX_FEE, target_max_notes, batch_size, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Builds, proves, and submits a retired-era shielded note revival (`SubmitEraMigrationRevival`)
/// via [`xcr_wallet::ShieldedPoolEngine::revive_retired_era_note`] (`[S5-E1]`).
pub fn revive_retired_era_note(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    req: &EraMigrationRevivalRequest,
) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let resp = session
        .pool_engine()
        .revive_retired_era_note(req, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok("Retired-era shielded note revived cleanly.".to_owned())
            } else {
                Ok(format!("Retired-era shielded note revived: {clean}"))
            }
        }
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Retired-era shielded note revival queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Retired-era note revival refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during retired-era note revival.".to_owned()),
    }
}

/// Builds, proves (under Suite `0x03`), and submits an emergency shielded-pool exit
/// (`SubmitEmergencyPoolExit`) via [`xcr_wallet::ShieldedPoolEngine::emergency_exit_note`] (`[S5-E1]`).
pub fn emergency_exit_pool_note(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    req: &EmergencyPoolExitRequest,
) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let resp = session
        .pool_engine()
        .emergency_exit_note(req, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            let clean = sanitize_terminal_text(&message);
            if clean.is_empty() {
                Ok("Emergency shielded-pool exit accepted.".to_owned())
            } else {
                Ok(format!("Emergency shielded-pool exit accepted: {clean}"))
            }
        }
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Emergency shielded-pool exit queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Emergency pool exit refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during emergency pool exit.".to_owned()),
    }
}

/// Saves this wallet's public key (`pay_to.pub`) for the node to pay on next startup, refusing
/// silent reward hijacks if `pay_to` / `pay_to.owner` already locks rewards to another profile.
pub fn pay_this_wallet(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    pay_this_wallet_with_override(layout, pin, false)
}

/// Same as [`pay_this_wallet`], allowing explicit administrative reassignment when `force_owner` is `true`.
///
/// When `force_owner == true` and a `pay_to.policy` already exists on disk, atomically replaces
/// and signs a fresh owner-signed `SignedRewardPolicy` targeting this wallet (`18 M-06`) so a
/// stale or corrupt `pay_to.policy` can never shadow the reassigned `pay_to.pub`.
///
/// When operating on Testnet / `auto` mode with Mainnet auto-cutover armed (`C-C08`), ALSO
/// pre-stages the Mainnet-derived `pay_to.pub` (and Mainnet-signed `pay_to.policy` when
/// `force_owner` replaces an existing policy) via [`xcr_console_node::stage_mainnet_pay_to`] /
/// [`xcr_console_node::stage_mainnet_reward_policy`] so Launch-Night auto-cutover NEVER strands
/// Mainnet mining rewards in Testnet keys.
pub fn pay_this_wallet_with_override(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    force_owner: bool,
) -> Result<String, String> {
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let (pk, mut genesis_kp_opt, master_role_opt): (
        PublicKey,
        Option<xcr_crypto::Keypair>,
        Option<(ZeroizingSeed, SlotRole)>,
    ) = if crate::watch_only::is_active_profile_watch_only(layout) {
        let desc = crate::watch_only::load_active_watch_descriptor(layout)?;
        if desc.account_pubkey.to_address() != desc.account_address {
            return Err(
                "Refused reward target: watch-only descriptor public key does not match account address."
                    .to_owned(),
            );
        }
        (desc.account_pubkey, None, None)
    } else {
        let session = svc.unlock(pin)?;
        if session.is_decoy() {
            // HI-30: Preserve plausible deniability without touching `layout.node_dir()` or
            // exposing a decoy-only refusal string: persist decoy reward routing solely inside the
            // isolated `SidecarScope::Decoy` temp directory.
            let decoy_dir = decoy_node_dir(svc.wallet_path(), session.network_seed())?;
            let decoy_pk = xcr_sdk::account_keypair(session.network_seed()).public_key();
            let profile = active_profile_name(layout);
            xcr_secrets::write_owner_only_file(
                &decoy_dir.join(PAY_TO_FILE),
                &pay_to_bytes(&decoy_pk),
            )
            .map_err(|e| e.to_string())?;
            let payable = xcr_crypto::format_payable_address(&decoy_pk.to_address());
            xcr_secrets::write_owner_only_file(
                &decoy_dir.join(PAY_TO_OWNER_FILE),
                format!("{profile}\t{payable}\n").as_bytes(),
            )
            .map_err(|e| e.to_string())?;
            return if xcr_console_node::status_at(layout).running {
                Ok("This wallet is saved as the reward address. Running nodes hot-reload pay_to.policy on the next epoch (or restart the node to apply immediately). Coins already in the node's own wallet stay there.".to_owned())
            } else {
                Ok("This wallet is saved as the reward address. The node pays it when it starts. Coins already in the node's own wallet stay there.".to_owned())
            };
        }
        let active = session.active_account();
        let genesis_kp = xcr_sdk::account_keypair(session.network_seed());
        let genesis_pk = genesis_kp.public_key();
        // `[HIGH-1]`: `xcr-node` (`[C-C07]`) credits direct-pubkey `pay_to.pub` rewards to
        // `rew_pk.to_address()` and verifies owner policy consistency against that key.
        // - Unrotated OR in-place rotated `SLH-DSA-256s` (`genesis_pk.to_address() == active.address`):
        //   write `genesis_pk` and sign policies with `&mut genesis_kp` so rewards keep crediting
        //   the persistent account address with zero owner self-lockout.
        // - Cross-wallet rotation onto another seed (`genesis_pk.to_address() != active.address`):
        //   fail closed on direct-pubkey `pay_to.pub` and direct the user to `@handle.xcr` routing.
        if genesis_pk.to_address() != active.address {
            return Err(
                "Refused direct-pubkey pay_to.pub for a cross-wallet rotated account: this seed's genesis public key does not match the bound persistent account address. Use `@handle.xcr` routing via `mine-to` or `reward-split` instead."
                    .to_owned(),
            );
        }
        let master = ZeroizingSeed::new(*session.master_seed());
        let role = session.role();
        (genesis_pk, Some(genesis_kp), Some((master, role)))
    };
    let profile = active_profile_name(layout);

    // Pre-validate Mainnet cutover binding before mutating disk when `C-C08` pre-staging is armed.
    let mut mainnet_stage_kp_opt: Option<(PublicKey, xcr_crypto::Keypair)> = None;
    if network == NetworkProfile::TestnetBeta
        && layout.auto_cutover_to_mainnet()
        && let Some((ref master, role)) = master_role_opt
    {
        let mainnet_session = WalletSessionService::new(svc.wallet_path(), NetworkProfile::Mainnet)
            .session_from_master_seed(master, role);
        let mainnet_active = mainnet_session.active_account();
        let mainnet_genesis_kp = xcr_sdk::account_keypair(mainnet_session.network_seed());
        let mainnet_genesis_pk = mainnet_genesis_kp.public_key();
        if mainnet_genesis_pk.to_address() != mainnet_active.address {
            return Err(
                "Refused direct-pubkey Mainnet cutover pre-staging for a cross-wallet rotated Mainnet account: use `@handle.xcr` routing via `mine-to` or `reward-split` instead."
                    .to_owned(),
            );
        }
        mainnet_stage_kp_opt = Some((mainnet_genesis_pk, mainnet_genesis_kp));
    }

    if !force_owner {
        check_reward_hijack_guard(layout, &profile, &pk)?;
    }

    write_pay_to_with_owner(layout, &profile, &pk)?;

    let node_dir = layout.node_dir();
    let policy_path = node_dir.join(PAY_TO_POLICY_FILE);
    let mut replaced_policy_rev: Option<u64> = None;
    if force_owner && fs::symlink_metadata(&policy_path).is_ok() {
        if let Some(ref mut genesis_kp) = genesis_kp_opt {
            let next_rev = match xcr_console_node::load_reward_policy_from_dir(&node_dir) {
                Ok(Some(existing)) => existing.revision.saturating_add(1),
                Ok(None) | Err(_) => 1,
            };
            let target = RewardTargetSpec::pubkey(pk, 1)
                .ok_or_else(|| "Invalid reward target public key.".to_owned())?;
            let policy = SignedRewardPolicy::sign_with_keypair(genesis_kp, next_rev, vec![target])
                .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
            xcr_secrets::write_owner_only_file(&policy_path, &policy.to_bytes())
                .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
            replaced_policy_rev = Some(next_rev);
        } else {
            fs::remove_file(&policy_path).map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        }
    }

    // C-C08: Pre-stage Mainnet-derived `pay_to.pub` (and Mainnet-signed `pay_to.policy` if
    // `force_owner` wrote a policy) so Launch-Night auto-cutover uses the true Mainnet wallet key.
    if let Some((mainnet_pk, mut mainnet_genesis_kp)) = mainnet_stage_kp_opt {
        let mainnet_owner = format!(
            "{profile}\t{}\n",
            xcr_crypto::format_payable_address(&mainnet_pk.to_address())
        );
        xcr_console_node::stage_mainnet_pay_to(
            &node_dir,
            &pay_to_bytes(&mainnet_pk),
            Some(&mainnet_owner),
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

        if let Some(next_rev) = replaced_policy_rev {
            let mainnet_target = RewardTargetSpec::pubkey(mainnet_pk, 1)
                .ok_or_else(|| "Invalid Mainnet reward target public key.".to_owned())?;
            let mainnet_policy = SignedRewardPolicy::sign_with_keypair(
                &mut mainnet_genesis_kp,
                next_rev,
                vec![mainnet_target],
            )
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
            xcr_console_node::stage_mainnet_reward_policy(&node_dir, &mainnet_policy)
                .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        }
    }

    if xcr_console_node::status_at(layout).running {
        Ok("This wallet is saved as the reward address. Running nodes hot-reload pay_to.policy on the next epoch (or restart the node to apply immediately). Coins already in the node's own wallet stay there.".to_owned())
    } else {
        Ok("This wallet is saved as the reward address. The node pays it when it starts. Coins already in the node's own wallet stay there.".to_owned())
    }
}

/// Zero-secret "Mine-to-Target" for walletless headless nodes: routes node rewards to either a
/// 33-byte public key (`66` hex characters, e.g. from `xcr-cli export-pubkey` or `pay_to.pub`)
/// or a `@handle.xcr` with **zero private keys stored on the server**.
///
/// Refuses if a local wallet exists on this machine (callers must authenticate via
/// [`crate::policy_and_pairing::set_reward_split_policy`] instead) or if `pay_to.policy` /
/// `pay_to.owner` already locks rewards to another owner.
pub fn watch_and_mine_target(layout: &Layout, raw_target: &str) -> Result<String, String> {
    if any_wallet_exists(layout) {
        return Err(
            "A wallet exists on this computer: unlock your wallet to change where this node sends mining rewards."
                .to_owned(),
        );
    }
    let trimmed = raw_target
        .trim()
        .strip_prefix("pubkey:")
        .unwrap_or_else(|| raw_target.trim());
    if trimmed.len() == 66
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && let Some(bytes) = xcr_sdk::hex_decode(trimmed)
        && let Some(pk) = pay_to_pubkey(&bytes)
    {
        layout.ensure_dirs().map_err(|e| e.to_string())?;
        let node_dir = layout.node_dir();
        match xcr_console_node::load_reward_policy_from_dir(&node_dir) {
            Ok(Some(_)) => {
                return Err(
                    "Refused to change miner reward target: node/pay_to.policy is locked by owner signature."
                        .to_owned(),
                );
            }
            Ok(None) => {}
            Err(err) => {
                return Err(format!(
                    "Refused to change miner reward target: node/pay_to.policy is corrupt or failed signature verification ({}).",
                    sanitize_terminal_text(&err.to_string())
                ));
            }
        }
        if let Ok(policy) = fs::read_to_string(node_dir.join(PAY_TO_POLICY_FILE))
            && matches!(policy.trim(), "locked" | "deny" | "immutable")
        {
            return Err(
                "Refused to change miner reward target: node/pay_to.policy is locked.".to_owned(),
            );
        }
        let payable = xcr_crypto::format_payable_address(&pk.to_address());
        if let Some((owner_profile, owner_addr)) = read_pay_to_owner(layout)
            && owner_profile != "watch:pubkey"
            && owner_addr != payable
        {
            return Err(format!(
                "Refused to overwrite miner reward target: rewards are already locked to profile '{}' ({}).",
                sanitize_terminal_text(&owner_profile),
                sanitize_terminal_text(&owner_addr)
            ));
        }
        let _ = fs::remove_file(node_dir.join(PAY_TO_HANDLE_FILE));
        xcr_secrets::write_owner_only_file(&node_dir.join(PAY_TO_FILE), &pay_to_bytes(&pk))
            .map_err(|e| e.to_string())?;
        xcr_secrets::write_owner_only_file(
            &node_dir.join(PAY_TO_OWNER_FILE),
            format!("watch:pubkey\t{payable}\n").as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        if layout.network_profile() == NetworkProfile::TestnetBeta
            && layout.auto_cutover_to_mainnet()
        {
            xcr_console_node::stage_mainnet_pay_to(
                &node_dir,
                &pay_to_bytes(&pk),
                Some(&format!("watch:pubkey\t{payable}\n")),
            )
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        }
        return Ok(format!(
            "Mining rewards are now routed to wallet {payable} (hot-reloaded next epoch; zero private keys stored on this node)."
        ));
    }
    watch_and_mine_handle(layout, raw_target)
}

/// Zero-secret "Mine-to-Handle": validates `@handle.xcr`, writes the normalized handle into
/// `node/pay_to` with **zero private keys on disk**, and queries live watch-only balance for
/// `@handle.xcr` when local or seed RPC is reachable.
pub fn watch_and_mine_handle(layout: &Layout, raw_handle: &str) -> Result<String, String> {
    let norm = xcr_sdk::normalize_xcr_handle(raw_handle).ok_or_else(|| {
        "Invalid @handle.xcr. Use 3-24 lowercase letters, digits, hyphens, or underscores."
            .to_owned()
    })?;
    let canonical = xcr_sdk::format_xcr_handle(&norm);
    layout.ensure_dirs().map_err(|e| e.to_string())?;

    // Respect owner policy / lock if a local wallet profile already locked `pay_to`,
    // and FAIL CLOSED on any corrupt or unreadable `pay_to.policy` (`18 M-06`)!
    let node_dir = layout.node_dir();
    match xcr_console_node::load_reward_policy_from_dir(&node_dir) {
        Ok(Some(_)) => {
            return Err(
                "Refused to change miner reward target: node/pay_to.policy is locked by owner signature."
                    .to_owned(),
            );
        }
        Ok(None) => {}
        Err(err) => {
            return Err(format!(
                "Refused to change miner reward target: node/pay_to.policy is corrupt or failed signature verification ({}).",
                sanitize_terminal_text(&err.to_string())
            ));
        }
    }
    if let Ok(policy) = fs::read_to_string(node_dir.join(PAY_TO_POLICY_FILE))
        && matches!(policy.trim(), "locked" | "deny" | "immutable")
    {
        return Err(
            "Refused to change miner reward target: node/pay_to.policy is locked.".to_owned(),
        );
    }
    if let Some((owner_profile, owner_addr)) = read_pay_to_owner(layout)
        && owner_profile != format!("watch:{norm}")
    {
        return Err(format!(
            "Refused to overwrite miner reward target: rewards are already locked to profile '{}' ({}).",
            sanitize_terminal_text(&owner_profile),
            sanitize_terminal_text(&owner_addr)
        ));
    }

    let handle_bytes =
        pay_to_handle_bytes(&norm).unwrap_or_else(|| format!("{canonical}\n").into_bytes());
    xcr_secrets::write_owner_only_file(&node_dir.join(PAY_TO_FILE), &handle_bytes)
        .map_err(|e| e.to_string())?;
    xcr_secrets::write_owner_only_file(
        &node_dir.join(PAY_TO_HANDLE_FILE),
        format!("{canonical}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    // HI-33: Pre-stage network-neutral `@handle.xcr` for Launch-Night auto-cutover so zero-secret
    // `mine-to @handle.xcr` reward routing survives midnight cutover cleanly into `node-mainnet/pay_to.pub`.
    if layout.network_profile() == NetworkProfile::TestnetBeta && layout.auto_cutover_to_mainnet() {
        xcr_console_node::stage_mainnet_pay_to(&node_dir, &handle_bytes, None)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    }

    let rpc_target = xcr_console_node::local_rpc(layout).ok();
    if let Some(addr) = rpc_target {
        match xcr_wallet::cli_resolve_onchain_handle(&canonical, addr) {
            Ok(NodeRpcResponse::HandleResolution {
                found: true, owner, ..
            }) => {
                let owner_text = xcr_crypto::format_payable_address(&owner);
                let bal_text = match xcr_p2p::rpc_call(
                    addr,
                    &NodeRpcRequest::GetAccount { address: owner },
                    Duration::from_secs(4),
                ) {
                    Ok(NodeRpcResponse::AccountInfo {
                        found: true,
                        balance,
                        ..
                    }) => balance.format_display(),
                    _ => Amount::ZERO.format_display(),
                };
                return Ok(format!(
                    "Mining target set to {canonical} ({owner_text}) — watch-only balance: {bal_text} (0 private keys on disk)."
                ));
            }
            Ok(NodeRpcResponse::HandleResolution { found: false, .. }) => {
                return Ok(format!(
                    "Mining target saved as {canonical} in node/pay_to ({canonical} is not registered on-chain yet; 0 private keys on disk)."
                ));
            }
            _ => {}
        }
    }

    Ok(format!(
        "Mining target saved as {canonical} in node/pay_to. Start the local node to query live watch-only balance (0 private keys on disk)."
    ))
}

/// Reads `<node_dir>/node.wallet` (`b"XCRSEED1"` + 32-byte seed) via owner-only I/O (`H7`),
/// queries its `Account` balance on `local_rpc(layout)`, and if `balance > MIN_BASE_FEE_BITS`,
/// sweeps the full available balance straight into the user's unlocked active wallet.
pub fn sweep_node_wallet(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let role = session.role();

    // HI-30: Under a duress decoy session, look only inside the isolated `SidecarScope::Decoy`
    // scratch node directory so real `layout.node_dir()/node.wallet` is never read or swept,
    // returning the exact normal no-wallet error without any decoy-only oracle message.
    let node_dir = if session.is_decoy() {
        decoy_node_dir(svc.wallet_path(), session.network_seed())?
    } else {
        layout.node_dir()
    };
    let node_wallet_path = {
        let current = node_dir.join(NODE_WALLET_FILE);
        let legacy = node_dir.join(LEGACY_MINER_WALLET_FILE);
        if current.is_file() || !legacy.is_file() {
            current
        } else {
            legacy
        }
    };
    if !node_wallet_path.is_file() {
        return Err(
            "No node.wallet file exists yet. Run the miner/node first so it generates one."
                .to_owned(),
        );
    }

    let mut raw =
        xcr_secrets::read_owner_only_file(&node_wallet_path).map_err(|e| e.to_string())?;
    // Delegate `XCRSEED1` parsing to `xcr-protocol`'s canonical `keystore_codec` (`BI-M01`).
    let node_master = xcr_crypto::keystore_codec::open_wallet_bytes(&raw, None);
    xcr_secrets::zeroize_vec(&mut raw);
    let node_master = node_master
        .map_err(|_| "node.wallet does not have a valid 40-byte XCRSEED1 header.".to_owned())?;

    let network = svc.network();
    let node_net_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(node_master.as_bytes(), network);
    let user_net_seed = session.network_seed();

    if node_net_seed.as_bytes() == user_net_seed {
        return Err("node.wallet already holds the same seed as the active wallet.".to_owned());
    }

    let addr = xcr_console_node::local_rpc(layout)?;
    let node_account_addr = xcr_sdk::account_keypair(node_net_seed.as_bytes()).address();
    let balance = match xcr_p2p::rpc_call(
        addr,
        &NodeRpcRequest::GetAccount {
            address: node_account_addr,
        },
        Duration::from_secs(8),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?
    {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => balance,
        NodeRpcResponse::AccountInfo { found: false, .. } => Amount::ZERO,
        NodeRpcResponse::Error(msg) => return Err(sanitize_terminal_text(&msg)),
        _ => return Err("Unexpected reply from local node when querying node.wallet.".to_owned()),
    };

    if balance.bits() <= MIN_BASE_FEE_BITS {
        return Ok(format!(
            "node.wallet has no spendable balance above the network fee ({}).",
            balance.format_display()
        ));
    }

    let moved = svc
        .run_legacy_cli(|| {
            xcr_wallet::cli_move_to_new_wallet_with_seeds(
                node_net_seed.as_bytes(),
                user_net_seed,
                balance,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let scan = scan_and_claim_stealth_for_wallet(
        svc.wallet_path(),
        network,
        user_net_seed,
        role,
        addr,
        None,
    )
    .unwrap_or(PassiveStealthScan {
        scanned: 0,
        next_seq: 0,
        pending_bits: 0,
        settled_bits: 0,
        updated_balance: None,
    });

    if scan.settled_bits > 0 {
        Ok(format!(
            "Swept {} from node.wallet into your active wallet.",
            moved.format_display()
        ))
    } else if scan.pending_bits > 0 {
        Ok(format!(
            "Swept {} from node.wallet into your active wallet (stealth claim queued — settles next epoch).",
            moved.format_display()
        ))
    } else {
        Ok(format!(
            "Swept {} from node.wallet to your active wallet's stealth address.",
            moved.format_display()
        ))
    }
}

fn require_node_for_wallet(layout: &Layout) -> Result<SocketAddr, String> {
    if !has_active_wallet(layout) {
        return Err("No wallet yet.".to_owned());
    }
    xcr_console_node::local_rpc(layout)
}

fn register_note_with_seed(layout: &Layout, master_seed: &ZeroizingSeed) -> String {
    if layout.network_profile() == NetworkProfile::Mainnet {
        return MAINNET_ACCOUNT_NOTE.to_owned();
    }
    match xcr_console_node::local_rpc(layout) {
        Ok(addr) => register_account_with_seed(layout, master_seed, addr)
            .unwrap_or_else(|_| ACCOUNT_LATER.to_owned()),
        Err(_) => ACCOUNT_LATER.to_owned(),
    }
}

pub(crate) fn open_wallet_for_layout(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::WalletFile, String> {
    let path = active_wallet_path(layout);
    if !wallet_present(&path) {
        return Err("No wallet yet.".to_owned());
    }
    if parse_unlock_secret(pin.as_str()).is_err() {
        return Err(PIN_REFUSED.to_owned());
    }
    Ok(xcr_wallet::WalletFile::with_passphrase(path, pin.clone()))
}

fn reward_target_unclaimed(layout: &Layout) -> bool {
    let node_dir = layout.node_dir();
    !node_dir.join(PAY_TO_FILE).exists()
        && !node_dir.join(PAY_TO_HANDLE_FILE).exists()
        && !node_dir.join(PAY_TO_POLICY_FILE).exists()
        && !node_dir.join(PAY_TO_OWNER_FILE).exists()
}

/// Returns a human-readable summary of the node's current miner reward target (`pay_to.owner` /
/// `pay_to.pub` / `pay_to.handle`), or `None` if rewards are currently unclaimed.
pub fn current_pay_to_summary(layout: &Layout) -> Option<String> {
    if let Some((owner_profile, owner_addr)) = read_pay_to_owner(layout) {
        if owner_addr.is_empty() {
            return Some(format!("profile '{owner_profile}'"));
        }
        return Some(format!("profile '{owner_profile}' ({owner_addr})"));
    }
    xcr_console_node::read_pay_to_target(&layout.node_dir()).map(|target| match target {
        xcr_contracts::reward_policy::RewardTarget::Handle(h) => format!("@{h}.xcr"),
        xcr_contracts::reward_policy::RewardTarget::Pubkey(pk) => {
            xcr_crypto::format_payable_address(&pk.to_address())
        }
    })
}

fn read_pay_to_owner(layout: &Layout) -> Option<(String, String)> {
    let raw = fs::read_to_string(layout.node_dir().join(PAY_TO_OWNER_FILE)).ok()?;
    let line = raw.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    if let Some((profile, addr)) = line.split_once('\t') {
        Some((profile.trim().to_owned(), addr.trim().to_owned()))
    } else {
        Some((line.to_owned(), String::new()))
    }
}

pub(crate) fn verify_owner_for_reward_policy(
    layout: &Layout,
    current_profile: &str,
    my_pk: &PublicKey,
) -> Result<(), String> {
    check_reward_hijack_guard(layout, current_profile, my_pk)
}

fn check_reward_hijack_guard(
    layout: &Layout,
    current_profile: &str,
    my_pk: &PublicKey,
) -> Result<(), String> {
    let node_dir = layout.node_dir();
    // Fail closed on corrupt or unverifiable `pay_to.policy` (`18 M-06`)!
    match xcr_console_node::load_reward_policy_from_dir(&node_dir) {
        Ok(Some(signed_policy)) if signed_policy.owner_pubkey != *my_pk => {
            let existing_addr =
                xcr_crypto::format_payable_address(&signed_policy.owner_pubkey.to_address());
            return Err(format!(
                "Refused to overwrite miner reward target: node/pay_to.policy is signed by a different owner ({existing_addr})."
            ));
        }
        Ok(Some(_)) | Ok(None) => {}
        Err(err) => {
            return Err(format!(
                "Refused to overwrite miner reward target: node/pay_to.policy is corrupt or failed signature verification ({}). Use force_owner to explicitly replace it.",
                sanitize_terminal_text(&err.to_string())
            ));
        }
    }
    if let Ok(policy) = fs::read_to_string(node_dir.join(PAY_TO_POLICY_FILE))
        && matches!(policy.trim(), "locked" | "deny" | "immutable")
    {
        return Err(
            "Refused to overwrite miner reward target: node/pay_to.policy locks the current reward target."
                .to_owned(),
        );
    }

    let my_addr = xcr_crypto::format_payable_address(&my_pk.to_address());
    if let Some((owner_profile, owner_addr)) = read_pay_to_owner(layout)
        && owner_profile != current_profile
        && (owner_addr.is_empty() || owner_addr != my_addr)
    {
        return Err(format!(
            "Refused to overwrite miner reward target: rewards are locked to profile '{}' ({}). Switch to that profile or use force_owner to reassign.",
            sanitize_terminal_text(&owner_profile),
            sanitize_terminal_text(&owner_addr),
        ));
    }

    let pay_to_path = node_dir.join(PAY_TO_FILE);
    if let Ok(bytes) = fs::read(&pay_to_path)
        && let Some(existing_pk) = pay_to_pubkey(&bytes)
        && existing_pk != *my_pk
    {
        let existing_addr = xcr_crypto::format_payable_address(&existing_pk.to_address());
        return Err(format!(
            "Refused to overwrite miner reward target: node/pay_to.pub already points to a different wallet ({existing_addr}). Use force_owner to reassign."
        ));
    }

    Ok(())
}

fn write_pay_to_with_owner(
    layout: &Layout,
    profile_slug: &str,
    pk: &PublicKey,
) -> Result<(), String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let node_dir = layout.node_dir();
    xcr_secrets::write_owner_only_file(&node_dir.join(PAY_TO_FILE), &pay_to_bytes(pk))
        .map_err(|e| e.to_string())?;
    let payable = xcr_crypto::format_payable_address(&pk.to_address());
    xcr_secrets::write_owner_only_file(
        &node_dir.join(PAY_TO_OWNER_FILE),
        format!("{profile_slug}\t{payable}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    match fs::remove_file(node_dir.join(PAY_TO_HANDLE_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}

/// Canonical network tag matching `xcr_wallet::wallet_file::network_file_name` (`"mainnet"` /
/// `"testnet"` / `"devnet"`).
fn network_dir_tag(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    }
}

fn record_new_wallet_birthday_epoch(
    layout: &Layout,
    wallet_path: &Path,
    passphrase: &ZeroizingPassphrase,
) -> Result<(), String> {
    let network = layout.network_profile();
    let (mut birthday_epoch, mut start_note_index) = match network {
        NetworkProfile::Mainnet => {
            let now = now_unix();
            let interval = network.epoch_interval_secs().max(1);
            let est = now
                .saturating_sub(xcr_consensus::MAINNET_GENESIS_UNIX)
                .checked_div(interval)
                .unwrap_or(0)
                .saturating_sub(1_440);
            (est, 0u64)
        }
        NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => (0u64, 0u64),
    };

    if let Ok(addr) = xcr_console_node::local_rpc(layout) {
        if let Ok(
            NodeRpcResponse::Status { epoch, .. } | NodeRpcResponse::NetworkTelemetry { epoch, .. },
        ) = WalletSessionService::rpc_call_bounded(
            addr,
            &NodeRpcRequest::GetStatus,
            Duration::from_secs(3),
        ) {
            birthday_epoch = epoch.0;
        }
        if let Ok(NodeRpcResponse::PqPoolCompactHeaders { total_notes, .. }) =
            WalletSessionService::rpc_call_bounded(
                addr,
                &NodeRpcRequest::GetPqPoolCompactHeaders {
                    start_index: 0,
                    shard_hint: None,
                    limit: 1,
                },
                Duration::from_secs(3),
            )
        {
            start_note_index = total_notes;
        }
    }

    let wallet = xcr_wallet::WalletFile::with_passphrase(wallet_path, passphrase.clone());
    WalletSessionService::new(wallet_path, network)
        .run_legacy_cli(|| {
            xcr_wallet::pq_wallet::set_wallet_birthday_epoch(
                &wallet,
                birthday_epoch,
                start_note_index,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

fn scan_and_claim_stealth_for_wallet(
    wallet_path: &Path,
    network: NetworkProfile,
    keys: &[u8; 32],
    role: SlotRole,
    node_addr: SocketAddr,
    explicit_from_seq: Option<u64>,
) -> Result<PassiveStealthScan, String> {
    let svc = WalletSessionService::new(wallet_path, network);
    let mut session = if let Some(seq) = explicit_from_seq {
        let mut mem_session = svc
            .session_from_network_seed(keys, role, false)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        mem_session
            .save_stealth_cursor(node_addr, seq)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        mem_session
    } else {
        svc.session_from_network_seed(keys, role, true)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?
    };

    let (scanned, next_seq, matches) = session
        .stealth_engine()
        .scan_and_claim(node_addr, true, &StealthScanOptions::default())
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let mut pending_bits = 0u128;
    let mut settled_bits = 0u128;
    let mut latest_balance = None;

    for (one_time_address, amt, was_claimed, new_bal, dec_memo) in matches {
        if was_claimed {
            settled_bits = settled_bits.saturating_add(amt.bits());
            latest_balance = Some(new_bal);
            // `18 M-07`: NEVER log failed/unclaimed stealth claims as "received"!
            // Note: `StealthSyncEngine` records `"received"` on disk-backed sessions; for custom
            // private kinds (or diskless `explicit_from_seq` scans), `append_history_dedup` keeps
            // the segmented activity log deduplicated cleanly.
            let kind = xcr_sdk::kind_for_private_payment(dec_memo.as_deref());
            append_history_dedup(
                wallet_path,
                network,
                keys,
                role,
                kind,
                amt,
                &one_time_address.short_hex(),
                dec_memo.as_deref().unwrap_or(""),
            )?;
        } else {
            pending_bits = pending_bits.saturating_add(amt.bits());
        }
    }

    Ok(PassiveStealthScan {
        scanned,
        next_seq,
        pending_bits,
        settled_bits,
        updated_balance: latest_balance,
    })
}

fn launch_dutch_epochs_for_network(network: NetworkProfile) -> u64 {
    match network {
        NetworkProfile::LocalDevnet => 0,
        NetworkProfile::TestnetBeta | NetworkProfile::Mainnet => {
            xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS
        }
    }
}

pub(crate) fn build_handle_register_request_at_epoch(
    wallet_path: Option<&Path>,
    network: NetworkProfile,
    keys: &[u8; 32],
    pending_norm: &str,
    current_epoch: u64,
) -> Result<(String, xcr_primitives::Hash32, NodeRpcRequest), &'static str> {
    let launch_dutch = launch_dutch_epochs_for_network(network);
    let fee = xcr_contracts::handles::handle_registration_fee_at(
        pending_norm,
        current_epoch,
        launch_dutch,
        0,
    )
    .ok_or("invalid handle name")?;
    let (owner, mut kp) = match wallet_path {
        Some(wp) => {
            let active = WalletSessionService::new(wp, network)
                .active_account_for_seed(keys, SlotRole::Alone);
            (active.address, active.keypair)
        }
        None => {
            let kp = xcr_sdk::account_keypair(keys);
            (kp.address(), kp)
        }
    };
    let stealth_uri = xcr_sdk::stealth_keypair(keys).meta_address().to_uri();
    // M5: Use `xcr-protocol`'s canonical 128-bit random salt helper (`HANDLE_REGISTER_SALT_DOMAIN`)
    // so a previously released `@handle.xcr` can be re-registered without hitting `tx_id` replay.
    let salt = xcr_crypto::custody_codecs::random_handle_register_salt();
    let (norm, actor, pk, signed_fee, tx_id, signature_bytes) =
        xcr_contracts::handles::sign_handle_register_with_keypair_and_fee(
            &network.chain_domain(),
            owner,
            &mut kp,
            pending_norm,
            &stealth_uri,
            fee,
            salt,
        )?;
    let req = NodeRpcRequest::RegisterOrTransferHandle {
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
    };
    Ok((norm, tx_id, req))
}

#[cfg(test)]
pub(crate) fn build_handle_register_request(
    network: NetworkProfile,
    keys: &[u8; 32],
    pending_norm: &str,
) -> Result<(String, NodeRpcRequest), &'static str> {
    let post_decay_epoch = launch_dutch_epochs_for_network(network);
    build_handle_register_request_at_epoch(None, network, keys, pending_norm, post_decay_epoch)
        .map(|(norm, _tx_id, req)| (norm, req))
}

fn pending_handle_op_path(wallet_path: &Path, network: NetworkProfile) -> PathBuf {
    xcr_wallet::sidecar_path_for_network(wallet_path, network, "pending_handle_op")
}

fn read_pending_handle_op(
    wallet_path: &Path,
    network: NetworkProfile,
) -> Option<(String, u64, u64)> {
    let raw =
        xcr_secrets::read_owner_only_file(&pending_handle_op_path(wallet_path, network)).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let mut parts = text.trim().split('\t');
    let norm = parts.next()?.trim().to_owned();
    let submitted_epoch = parts.next()?.trim().parse::<u64>().ok()?;
    let submitted_unix = parts.next()?.trim().parse::<u64>().ok()?;
    Some((norm, submitted_epoch, submitted_unix))
}

fn write_pending_handle_op(
    wallet_path: &Path,
    network: NetworkProfile,
    norm: &str,
    submitted_epoch: u64,
    submitted_unix: u64,
    tx_id: xcr_primitives::Hash32,
) -> std::io::Result<()> {
    let payload = format!(
        "{norm}\t{submitted_epoch}\t{submitted_unix}\t{}\n",
        tx_id.to_hex()
    );
    xcr_secrets::write_owner_only_file(
        &pending_handle_op_path(wallet_path, network),
        payload.as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
fn maybe_auto_claim_pending_handle(
    wallet_path: &Path,
    network: NetworkProfile,
    keys: &[u8; 32],
    role: SlotRole,
    account_addr: Address,
    balance: Amount,
    node_addr: SocketAddr,
    allow_handle_spend: bool,
) {
    // H3: Under a duress decoy PIN, NEVER read, register, or promote real handle sidecars.
    if role.is_decoy() {
        return;
    }
    let Some(pending_norm) = read_pending_handle_norm_for_role(wallet_path, role) else {
        return;
    };

    if let Ok(NodeRpcResponse::HandleResolution {
        found: true, owner, ..
    }) = xcr_wallet::cli_resolve_onchain_handle(&pending_norm, node_addr)
    {
        if owner == account_addr {
            let _ = promote_pending_handle_for_role(wallet_path, &pending_norm, role);
            let _ = fs::remove_file(pending_handle_op_path(wallet_path, network));
        }
        return;
    }

    if !allow_handle_spend {
        return;
    }

    // Query live epoch for exact Launch-Month 50x Dutch decay handle fee (`20 HIGH-11`).
    let current_epoch = match WalletSessionService::rpc_call_bounded(
        node_addr,
        &NodeRpcRequest::GetStatus,
        Duration::from_millis(800),
    ) {
        Ok(NodeRpcResponse::Status { epoch, .. })
        | Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) => epoch.0,
        _ => 0,
    };

    // `18 M-08`: Prevent duplicate random-salt handle registrations within the same epoch.
    let now = now_unix();
    if let Some((op_norm, op_epoch, op_unix)) = read_pending_handle_op(wallet_path, network)
        && op_norm == pending_norm
        && (op_epoch == current_epoch
            || now.saturating_sub(op_unix) < HANDLE_PENDING_OP_COOLDOWN_SECS)
    {
        return;
    }

    let launch_dutch = launch_dutch_epochs_for_network(network);
    let Some(handle_fee) = xcr_contracts::handles::handle_registration_fee_at(
        &pending_norm,
        current_epoch,
        launch_dutch,
        0,
    ) else {
        return;
    };
    let required_bits = handle_fee.bits().saturating_add(MIN_BASE_FEE_BITS);
    if balance.bits() < required_bits {
        return;
    }

    let Ok((norm, tx_id, req)) = build_handle_register_request_at_epoch(
        Some(wallet_path),
        network,
        keys,
        &pending_norm,
        current_epoch,
    ) else {
        return;
    };

    if write_pending_handle_op(wallet_path, network, &norm, current_epoch, now, tx_id).is_err() {
        // Fail closed BEFORE spending handle-registration fees if the anti-duplicate cooldown
        // marker cannot be durably recorded (`18 M-08`, `MD-23`).
        return;
    }
    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
        WalletSessionService::rpc_call_bounded(node_addr, &req, Duration::from_millis(1_200))
    {
        let _ = promote_pending_handle_for_role(wallet_path, &norm, role);
        let _ = fs::remove_file(pending_handle_op_path(wallet_path, network));
    }
}

fn register_account_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    addr: SocketAddr,
) -> Result<String, String> {
    let network = layout.network_profile();
    if network == NetworkProfile::Mainnet {
        return Ok(MAINNET_ACCOUNT_NOTE.to_owned());
    }
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let grant = Amount::from_bits(20u128 * BITS_PER_CREDIT);
    let wallet_path = active_wallet_path(layout);
    let daily = xcr_wallet::daily_limit::load_effective_daily_limit(&wallet_path, now_unix())
        .unwrap_or(xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT);
    let (address, public_key, signature) =
        xcr_sdk::sign_account_registration(&network.chain_domain(), keys.as_bytes(), daily, grant);
    let request = NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: daily,
        signature,
    };
    let response =
        WalletSessionService::rpc_call_bounded(addr, &request, Duration::from_millis(1_500))
            .map_err(|e| e.to_string())?;
    Ok(registration_note(response))
}

fn registration_note(response: NodeRpcResponse) -> String {
    match response {
        NodeRpcResponse::Error(message) => {
            format!(
                "The wallet is saved. The node said: {}",
                sanitize_terminal_text(&message)
            )
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => format!(
            "The wallet is saved. The node said: {}",
            sanitize_terminal_text(&message)
        ),
        _ => "Account registered.".to_owned(),
    }
}

/// Formats any full-range `u128` [`Amount`] with exact 12-decimal precision and zero `u64`
/// truncation (`[S5-M1]`).
pub fn format_exact_xcr(amount: Amount) -> String {
    let bits = amount.bits();
    format!(
        "{}.{:012} XCR",
        bits / BITS_PER_CREDIT,
        bits % BITS_PER_CREDIT
    )
}

fn format_balance_with_pool_and_stealth(
    network: NetworkProfile,
    response: NodeRpcResponse,
    shielded_pool_bits: u128,
    pending_stealth_bits: u128,
    settled_stealth_bits: u128,
) -> String {
    if shielded_pool_bits > 0 {
        let acct_bits = match &response {
            NodeRpcResponse::AccountInfo {
                found: true,
                balance,
                ..
            } => balance.bits(),
            _ => 0,
        };
        let total_bits = acct_bits.saturating_add(shielded_pool_bits);
        let mut line = format!(
            "Balance: {} (Shielded Pool: {} + Public Account: {})",
            format_exact_xcr(Amount::from_bits(total_bits)),
            format_exact_xcr(Amount::from_bits(shielded_pool_bits)),
            format_exact_xcr(Amount::from_bits(acct_bits)),
        );
        if pending_stealth_bits > 0 {
            line.push_str(&format!(
                " (+ {} stealth claimed — settles next epoch)",
                format_exact_xcr(Amount::from_bits(pending_stealth_bits))
            ));
        } else if settled_stealth_bits > 0 {
            line.push_str(&format!(
                " (+ {} stealth claimed)",
                format_exact_xcr(Amount::from_bits(settled_stealth_bits))
            ));
        }
        return line;
    }
    format_balance_with_stealth(
        network,
        response,
        pending_stealth_bits,
        settled_stealth_bits,
    )
}

fn format_balance_with_stealth(
    network: NetworkProfile,
    response: NodeRpcResponse,
    pending_stealth_bits: u128,
    settled_stealth_bits: u128,
) -> String {
    match response {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => {
            if pending_stealth_bits > 0 {
                format!(
                    "Balance: {} (+ {} stealth claimed — settles next epoch)",
                    format_exact_xcr(balance),
                    format_exact_xcr(Amount::from_bits(pending_stealth_bits))
                )
            } else if settled_stealth_bits > 0 {
                format!(
                    "Balance: {} (+ {} stealth claimed)",
                    format_exact_xcr(balance),
                    format_exact_xcr(Amount::from_bits(settled_stealth_bits))
                )
            } else {
                format!("Balance: {}", format_exact_xcr(balance))
            }
        }
        NodeRpcResponse::AccountInfo { found: false, .. } => {
            if pending_stealth_bits > 0 {
                format!(
                    "Balance: {} (+ {} stealth claimed — settles next epoch)",
                    format_exact_xcr(Amount::ZERO),
                    format_exact_xcr(Amount::from_bits(pending_stealth_bits))
                )
            } else if network == NetworkProfile::Mainnet {
                format!(
                    "Balance: {} (account not yet active on-chain — receiving XCR activates it).",
                    format_exact_xcr(Amount::ZERO)
                )
            } else {
                "Balance: no account yet. It registers once the node is running.".to_owned()
            }
        }
        NodeRpcResponse::Error(message) => format!("Balance: {}", sanitize_terminal_text(&message)),
        _ => "Balance: the node sent an unexpected reply.".to_owned(),
    }
}

#[cfg(test)]
fn format_balance(response: NodeRpcResponse) -> String {
    format_balance_with_stealth(NetworkProfile::TestnetBeta, response, 0, 0)
}

fn sent_result(sent: &PaySent) -> Result<String, String> {
    let text = describe_sent(sent);
    match &sent.answer {
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
        | NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(text),
        _ => Err(text),
    }
}

// ============================================================================================== //
// TOFU Handle Pinning (`IFR-05`), Fee Sponsorship (`IFR-06`), & Pre-Signed Heartbeats (`IFR-14`) //
// ============================================================================================== //

/// Canonical `xcr-protocol` sponsored fee voucher wire type and `xcrsponsor1:` URI prefix (`IFR-06`).
pub use xcr_wire_protocol::cold_sign_wire::{SPONSOR_VOUCHER_PREFIX, SponsoredFeeVoucherWire};

/// Lists recorded `@handle.xcr` Trust-On-First-Use (TOFU) pins for the active wallet (`IFR-05`).
pub fn list_handle_pins(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<Vec<xcr_wallet::handles::HandlePinRecord>, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err("Watch-only profile does not hold handle TOFU pins.".to_owned());
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| xcr_wallet::handles::cli_load_handle_pins(&wallet))
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Explicitly approves and updates the TOFU pin for `raw_handle` after out-of-band verification
/// (`IFR-05`), returning the newly pinned stealth URI.
pub fn approve_handle_pin(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    raw_handle: &str,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err("Active profile is watch-only and cannot update wallet TOFU pins.".to_owned());
    }
    if raw_handle.chars().any(is_unsafe_terminal_char) {
        return Err("Handle contains unsafe control or BiDi characters.".to_owned());
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    let addr = require_node_for_wallet(layout)?;
    let stealth_uri = WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| {
            xcr_wallet::handles::cli_approve_handle_key_change(&wallet, raw_handle.trim(), addr)
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    let norm =
        xcr_sdk::normalize_xcr_handle(raw_handle).unwrap_or_else(|| raw_handle.trim().to_owned());
    Ok(format!(
        "Approved updated TOFU key pin for @{} ({}).",
        sanitize_terminal_text(&format!("{norm}.xcr")),
        sanitize_terminal_text(&stealth_uri)
    ))
}

/// Corroborates `raw_handle` across at least 2 distinct peer addresses (`IFR-05`), refusing any
/// equivocating peers.
pub fn corroborate_handle_peers(
    layout: &Layout,
    raw_handle: &str,
    peers: &[SocketAddr],
) -> Result<String, String> {
    if raw_handle.chars().any(is_unsafe_terminal_char) {
        return Err("Handle contains unsafe control or BiDi characters.".to_owned());
    }
    let resp = WalletSessionService::run_legacy_cli_for_network(layout.network_profile(), || {
        xcr_wallet::handles::cli_corroborate_handle(raw_handle.trim(), peers)
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::HandleResolution {
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
            ..
        } => Ok(format!(
            "Corroborated @{}.xcr across {} peer(s): owner={} epoch={} stealth={}",
            sanitize_terminal_text(&normalized_name),
            peers.len(),
            xcr_crypto::format_payable_address(&owner),
            owner_since_epoch,
            sanitize_terminal_text(&stealth_uri)
        )),
        other => Err(format!(
            "Unexpected handle corroboration response: {}",
            sanitize_terminal_text(&format!("{other:?}"))
        )),
    }
}

/// Issues a canonical `xcr-protocol` [`SponsoredFeeVoucherWire`] (`xcrsponsor1:<base64url>`)
/// from the active wallet covering up to `max_fee_xcr` for `beneficiary_spec` (`address:...`,
/// 64-hex account address, or `@handle.xcr` when the local node is running) for `valid_secs`
/// seconds (`IFR-06`), delegating 100% to [`xcr_wallet::handle_onboarding::cli_issue_fee_sponsorship`].
pub fn issue_fee_sponsorship_voucher(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    beneficiary_spec: &str,
    max_fee_xcr: &str,
    valid_secs: u64,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err("Watch-only profile holds zero signing keys to sponsor fees.".to_owned());
    }
    if beneficiary_spec.chars().any(is_unsafe_terminal_char) {
        return Err("Beneficiary contains unsafe control or BiDi characters.".to_owned());
    }
    let trimmed = beneficiary_spec.trim();
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let role = session.role();
    drop(session);
    let beneficiary = if let Some(addr) = xcr_crypto::parse_payable_address(trimmed) {
        addr
    } else if let Some(raw) = xcr_sdk::hex_decode(trimmed).filter(|b| b.len() == 32) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Address::from_bytes(arr)
    } else {
        let addr = require_node_for_wallet(layout)?;
        let wallet_path = active_wallet_path(layout);
        // HI-30 / RC1-H2: Always pass an explicit role-scoped pin anchor so `SlotRole::Decoy`
        // uses its isolated ephemeral temp anchor and NEVER touches primary `<wallet>.handlepins`,
        // global `default.wallet.handlepins`, or any `.decoy.*` file beside `wallet_path`.
        let pin_anchor = xcr_wallet::handles::handle_pins_anchor_for_role(&wallet_path, role);
        svc.run_legacy_cli(|| {
            xcr_wallet::cli_resolve_account_address_for_wallet(
                Some(pin_anchor.as_path()),
                trimmed,
                addr,
            )
        })
        .map_err(|e| {
            format!(
                "Invalid beneficiary '{}' (expected address:..., 64-hex address, or resolvable @handle.xcr): {}",
                sanitize_terminal_text(trimmed),
                sanitize_terminal_text(&e.to_string())
            )
        })?
    };
    let max_fee = xcr_sdk::parse_decimal_xcr(max_fee_xcr)
        .ok_or_else(|| "Could not read max_fee amount (e.g. 0.01).".to_owned())?;
    if valid_secs == 0 {
        return Err("Validity duration must be at least 1 second.".to_owned());
    }
    let expires_unix = now_unix().saturating_add(valid_secs);
    let wallet = open_wallet_for_layout(layout, pin)?;
    let voucher = svc
        .run_legacy_cli(|| {
            xcr_wallet::handle_onboarding::cli_issue_fee_sponsorship(
                &wallet,
                beneficiary,
                max_fee,
                expires_unix,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    Ok(voucher.to_uri())
}

/// Verifies a canonical `xcrsponsor1:<base64url>` [`SponsoredFeeVoucherWire`] against the active
/// network chain domain and current UTC clock (`IFR-06`), delegating 100% to
/// [`SponsoredFeeVoucherWire::from_uri`] and [`SponsoredFeeVoucherWire::verify`].
pub fn verify_fee_sponsorship_voucher(
    layout: &Layout,
    voucher_uri: &str,
) -> Result<SponsoredFeeVoucherWire, String> {
    let trimmed = voucher_uri.trim();
    let voucher = SponsoredFeeVoucherWire::from_uri(trimmed)
        .or_else(|| {
            xcr_sdk::hex_decode(trimmed).and_then(|bytes| SponsoredFeeVoucherWire::decode(&bytes))
        })
        .ok_or_else(|| {
            "Malformed sponsor voucher (expected canonical `xcrsponsor1:<base64url>` URI)."
                .to_owned()
        })?;
    let now = now_unix();
    let chain = layout.network_profile().chain_domain();
    let valid = voucher.expires_unix != 0 && voucher.verify(&chain, now);
    if !valid {
        return Err(
            "Sponsor fee voucher is invalid, expired, or does not match this network.".to_owned(),
        );
    }
    Ok(voucher)
}

/// Opens the active wallet's on-chain `Account` with zero balance using a sponsor-signed
/// `xcrsponsor1:` [`SponsoredFeeVoucherWire`] via `NodeRpcRequest::SponsoredRegisterAccount`
/// (RPC tag `221`, `IFR-06`), delegating 100% to
/// [`xcr_wallet::handle_onboarding::cli_sponsored_register_account`].
pub fn sponsored_register_account(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    voucher_uri: &str,
    daily_limit_xcr: Option<&str>,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero signing keys."
                .to_owned(),
        );
    }
    let daily_limit = match daily_limit_xcr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            xcr_sdk::parse_decimal_xcr(raw)
                .ok_or_else(|| "Could not read daily limit amount (e.g. 250.0).".to_owned())?,
        ),
        None => None,
    };
    let addr = require_node_for_wallet(layout)?;
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (account_addr, resp) = WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| {
            xcr_wallet::handle_onboarding::cli_sponsored_register_account(
                &wallet,
                voucher_uri.trim(),
                daily_limit,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => Ok(format!(
            "Sponsored account registered: {} ({})",
            xcr_crypto::format_payable_address(&account_addr),
            sanitize_terminal_text(&message)
        )),
        NodeRpcResponse::ContractPending { .. } => Ok(format!(
            "Sponsored account registration queued for {} — settles next epoch.",
            xcr_crypto::format_payable_address(&account_addr)
        )),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Sponsored account registration refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during sponsored account registration.".to_owned()),
    }
}

/// Registers `@handle.xcr` on-chain for the active wallet with its fee paid by a sponsor-signed
/// `xcrsponsor1:` [`SponsoredFeeVoucherWire`] via `NodeRpcRequest::SponsoredRegisterOrTransferHandle`
/// (RPC tag `222`, `IFR-06`), delegating 100% to
/// [`xcr_wallet::handle_onboarding::cli_sponsored_register_handle`].
pub fn sponsored_register_handle(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    raw_handle: &str,
    voucher_uri: &str,
    fee_override_xcr: Option<&str>,
) -> Result<String, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero signing keys."
                .to_owned(),
        );
    }
    if raw_handle.chars().any(is_unsafe_terminal_char) {
        return Err("Handle contains unsafe control or BiDi characters.".to_owned());
    }
    let fee_override = match fee_override_xcr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            xcr_sdk::parse_decimal_xcr(raw)
                .ok_or_else(|| "Could not read fee override amount (e.g. 0.10).".to_owned())?,
        ),
        None => None,
    };
    let addr = require_node_for_wallet(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let role = session.role();
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (formatted, resp) = svc
        .run_legacy_cli(|| {
            xcr_wallet::handle_onboarding::cli_sponsored_register_handle(
                &wallet,
                raw_handle.trim(),
                voucher_uri.trim(),
                fee_override,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            if let Some(norm) = xcr_sdk::normalize_xcr_handle(raw_handle) {
                let _ = promote_pending_handle_for_role(wallet.path(), &norm, role);
            }
            Ok(format!(
                "Sponsored handle registered: {} ({})",
                sanitize_terminal_text(&formatted),
                sanitize_terminal_text(&message)
            ))
        }
        NodeRpcResponse::ContractPending { .. } => Ok(format!(
            "Sponsored handle registration queued for {} — settles next epoch.",
            sanitize_terminal_text(&formatted)
        )),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Sponsored handle registration refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node during sponsored handle registration.".to_owned()),
    }
}

/// Exports `count` (`1..=120`) watch-only epoch-gated `XCRHBS01` pre-signed heartbeats spaced
/// `interval_epochs` (`>= 60`) apart starting at `first_epoch` to `out_path` (`IFR-14`).
/// The exported file contains ZERO secret key material.
pub fn export_presigned_heartbeats(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    first_epoch: u64,
    interval_epochs: u64,
    count: usize,
    out_path: &Path,
) -> Result<usize, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Watch-only profile holds zero signing keys to pre-sign heartbeats.".to_owned(),
        );
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    WalletSessionService::for_layout(layout)
        .run_legacy_cli(|| {
            xcr_wallet::inheritance::cli_export_presigned_heartbeats(
                &wallet,
                xcr_primitives::EpochId(first_epoch),
                interval_epochs,
                count,
                out_path,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Submits any currently due `ProofOfLife` check-in from an exported watch-only `XCRHBS01` schedule
/// file at `schedule_path` (`IFR-14`). Requires ZERO wallet file and ZERO passphrase.
pub fn submit_due_presigned_heartbeat(
    layout: &Layout,
    schedule_path: &Path,
) -> Result<String, String> {
    // `[MEDIUM-6]`: Watch-only heartbeat relay machines hold ZERO wallet files; connect directly
    // via `local_rpc(layout)` without requiring an active wallet file on disk.
    let addr = xcr_console_node::local_rpc(layout)?;
    let res = WalletSessionService::run_legacy_cli_for_network(layout.network_profile(), || {
        xcr_wallet::inheritance::cli_submit_due_presigned_heartbeat(schedule_path, addr)
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match res {
        None => Ok(
            "No pre-signed heartbeat in this schedule is currently due for the node's live epoch."
                .to_owned(),
        ),
        Some((
            target_epoch,
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            },
        )) => Ok(format!(
            "Submitted pre-signed heartbeat for epoch {} ({}).",
            target_epoch.0,
            sanitize_terminal_text(&message)
        )),
        Some((
            target_epoch,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            },
        ))
        | Some((target_epoch, NodeRpcResponse::Error(message))) => Err(format!(
            "Pre-signed heartbeat for epoch {} refused: {}",
            target_epoch.0,
            sanitize_terminal_text(&message)
        )),
        Some((target_epoch, _)) => Err(format!(
            "Unexpected reply submitting pre-signed heartbeat for epoch {}.",
            target_epoch.0
        )),
    }
}

/// Loads the active and pending daily spending limit policy for the active wallet profile.
/// Under `SlotRole::Decoy`, returns the default `250 XCR` policy without reading `.dailylimit`.
pub fn wallet_daily_limit_status(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::daily_limit::DailyLimitPolicy, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let session = svc.unlock(pin)?;
    xcr_wallet::daily_limit::load_daily_limit_policy_for_role(
        &wallet_path,
        session.role(),
        now_unix(),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Updates the daily spending limit for the active wallet profile (`raw_limit` may be a decimal
/// XCR amount such as `"50"` or `"10000"`, or `"unlimited"` / `"none"`).
/// Decreases take effect immediately; increases enter a 24-hour cooling-down period.
pub fn wallet_set_daily_limit(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    raw_limit: &str,
) -> Result<xcr_wallet::daily_limit::DailyLimitPolicy, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let requested = xcr_wallet::daily_limit::parse_daily_limit_spec(raw_limit)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let session = svc.unlock(pin)?;
    xcr_wallet::daily_limit::set_daily_limit_for_role(
        &wallet_path,
        session.role(),
        requested,
        now_unix(),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Cancels any unmatured pending daily spending limit increase on the active wallet profile.
pub fn wallet_cancel_daily_limit(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(xcr_wallet::daily_limit::DailyLimitPolicy, bool), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let session = svc.unlock(pin)?;
    xcr_wallet::daily_limit::cancel_daily_limit_for_role(&wallet_path, session.role(), now_unix())
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

fn describe_sent(sent: &PaySent) -> String {
    let mut line = match &sent.answer {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => {
            if matches!(sent.route, PayRoute::Public { .. }) {
                if message.contains("Safety Vault") {
                    format!(
                        "Queued via 24h Safety Vault: {}",
                        sanitize_terminal_text(message)
                    )
                } else {
                    "Sent publicly.".to_owned()
                }
            } else {
                "Sent privately.".to_owned()
            }
        }
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {
            let mut line = "Sent publicly.".to_owned();
            if let PayRoute::Public { why: Some(why) } = sent.route {
                let clean_why = sanitize_terminal_text(why);
                if !clean_why.is_empty() {
                    line.push(' ');
                    line.push_str(&clean_why);
                }
            }
            line
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => refusal(message),
        NodeRpcResponse::Error(message) => refusal(message),
        _ => "The node answered, but the payment result was not a receipt.".to_owned(),
    };
    if let Some(extra) = sent.shield.as_ref().and_then(|shield| shield.line()) {
        let clean_extra = sanitize_terminal_text(&extra);
        if !clean_extra.is_empty() {
            line.push(' ');
            line.push_str(&clean_extra);
        }
    }
    line
}

fn refusal(message: &str) -> String {
    let clean = sanitize_terminal_text(message);
    if clean.is_empty() {
        "The node refused the payment.".to_owned()
    } else {
        format!("The node refused the payment: {clean}")
    }
}

fn wallet_present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::activity::{recent_activity_lines, recent_activity_lines_with_seed};
    use crate::backup_verify::verify_backup_dry_run;
    use crate::profiles::{
        active_handle_badge, active_handle_badge_for_role, list_wallet_profiles,
        pending_handle_path, promote_pending_handle, switch_wallet_profile,
    };
    use std::sync::Mutex;
    use xcr_console_node::{START_NODE, TempLayout, status_at};
    use xcr_primitives::Hash32;

    #[test]
    fn create_restore_and_offline_balance() {
        let tmp = TempLayout::new("wallet");
        let layout = &tmp.layout;
        assert!(create_wallet(layout, "135790", false).is_err());
        assert!(create_wallet(layout, "short77", false).is_err());
        let created = create_wallet(layout, "correct- battery9", false).unwrap();
        assert_eq!(created.words.split_whitespace().count(), 24);
        assert!(
            created
                .card
                .contains(created.words.split_whitespace().next().unwrap())
        );
        assert!(created.address.starts_with("address:"));
        assert!(
            created
                .stealth
                .as_deref()
                .is_some_and(|uri| !uri.is_empty())
        );
        assert!(
            created
                .short_code
                .as_deref()
                .is_some_and(|code| code.starts_with("xcrsid1_"))
        );
        assert_eq!(created.handle, None);
        let expected_note = if layout.network_profile() == NetworkProfile::Mainnet {
            MAINNET_ACCOUNT_NOTE
        } else {
            ACCOUNT_LATER
        };
        assert_eq!(created.note, expected_note);
        assert!(layout.wallet_file().is_file());
        let sealed = xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&sealed));
        assert!(!sealed.windows(32).any(|w| w == created.words.as_bytes()));
        assert!(layout.node_dir().join(PAY_TO_FILE).is_file());
        let linked = status_at(layout);
        assert!(linked.reward_line.contains(&created.address));

        let pin = ZeroizingPassphrase::new("correct- battery9".to_owned());
        let again = receive_address(layout, &pin).unwrap();
        assert_eq!(again.address, created.address);
        assert_eq!(again.short_code, created.short_code);
        let (ident_text, _) = account_identity(layout, &pin).unwrap();
        assert_eq!(ident_text, created.address);
        let wrong = receive_address(
            layout,
            &ZeroizingPassphrase::new("wrong-passphrase".to_owned()),
        );
        assert!(wrong.unwrap_err().contains("PIN"));
        assert!(parse_pin("13579").is_err());
        assert!(parse_pin("1357901").is_err());
        assert!(parse_pin("12345678\n").is_err());
        assert!(parse_pin("12345678").is_ok());
        assert!(parse_unlock_secret("135790").is_ok());

        let balance = balance_line(layout, &pin).unwrap_err();
        assert_eq!(balance, START_NODE);
        let send = send_payment(layout, &pin, "address:00", "1", "").unwrap_err();
        assert_eq!(send, START_NODE);

        assert!(create_wallet(layout, "correct- battery9", false).is_err());
        let before = xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap();
        let bad =
            restore_wallet(layout, "not a wallet phrase", "correct- battery9", true).unwrap_err();
        assert!(!bad.is_empty());
        assert_eq!(
            xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap(),
            before
        );
        assert!(restore_wallet(layout, &created.words, "135790", true).is_err());
        assert!(restore_wallet(layout, &created.words, "correct- battery9", false).is_err());
        assert_eq!(
            xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap(),
            before
        );

        let restored = restore_wallet(layout, &created.words, "second-passphrase9", true).unwrap();
        assert_eq!(restored.address, created.address);
        let resealed = xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&resealed));
        assert_ne!(resealed, before);

        let chosen = pay_this_wallet(
            layout,
            &ZeroizingPassphrase::new("second-passphrase9".to_owned()),
        )
        .unwrap();
        assert!(chosen.contains("when it starts"));
        let pay = xcr_secrets::read_owner_only_file(&layout.node_dir().join(PAY_TO_FILE)).unwrap();
        assert_eq!(pay.len(), 33);
        let status = status_at(layout);
        assert!(status.reward_line.contains(&created.address));
        let refused = pay_this_wallet(layout, &ZeroizingPassphrase::new("000000".to_owned()));
        assert!(refused.unwrap_err().contains("PIN"));
    }

    #[test]
    fn receive_short_code_handle_display_and_pending_stealth_balance_formatting() {
        let tmp = TempLayout::new("short-code-handle");
        let layout = &tmp.layout;
        let created =
            create_profile_wallet(layout, Some("@Sam.XCR"), "sam-passphrase-99", false).unwrap();
        let short_code = created.short_code.as_deref().expect("short code present");
        assert!(short_code.starts_with("xcrsid1_"));
        assert!(short_code.len() < 96, "short code stays compact for SSH");
        assert!(xcr_crypto::parse_stealth_short_code(short_code).is_some());
        assert_eq!(
            created.handle.as_deref(),
            Some("@sam.xcr (pending auto-claim)")
        );

        let pin = ZeroizingPassphrase::new("sam-passphrase-99".to_owned());
        let recv = receive_address(layout, &pin).unwrap();
        assert_eq!(recv.short_code.as_deref(), Some(short_code));
        assert_eq!(
            recv.handle.as_deref(),
            Some("@sam.xcr (pending auto-claim)")
        );

        // Once promoted to `.claimed_handle`, receive_address displays `@sam.xcr`:
        let wallet_path = active_wallet_path(layout);
        promote_pending_handle(&wallet_path, "sam").unwrap();
        let recv_claimed = receive_address(layout, &pin).unwrap();
        assert_eq!(recv_claimed.handle.as_deref(), Some("@sam.xcr"));

        // Verify 12-decimal `u128` pending stealth claim formatting & default fee (C1):
        assert_eq!(DEFAULT_TX_FEE, Amount::from_bits(MIN_BASE_FEE_BITS));
        assert_eq!(MIN_BASE_FEE_BITS, 10_000_000);
        assert_eq!(BITS_PER_CREDIT, 1_000_000_000_000);

        let formatted = format_balance_with_stealth(
            NetworkProfile::TestnetBeta,
            NodeRpcResponse::AccountInfo {
                found: true,
                balance: Amount::from_credits(10).unwrap(),
                nonce: 1,
                daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
            },
            Amount::from_credits(5).unwrap().bits(),
            0,
        );
        assert_eq!(
            formatted,
            "Balance: 10.000000000000 XCR (+ 5.000000000000 XCR stealth claimed — settles next epoch)"
        );

        // Values > u64::MAX format accurately at 12 decimal places:
        let huge_bits = Amount::from_credits(25_000_000).unwrap().bits();
        assert!(huge_bits > u128::from(u64::MAX));
        let formatted_huge = format_balance_with_stealth(
            NetworkProfile::TestnetBeta,
            NodeRpcResponse::AccountInfo {
                found: true,
                balance: Amount::from_bits(1),
                nonce: 2,
                daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
            },
            0,
            huge_bits,
        );
        assert_eq!(
            formatted_huge,
            "Balance: 0.000000000001 XCR (+ 25000000.000000000000 XCR stealth claimed)"
        );
    }

    #[test]
    fn multi_profile_isolation_switching_pending_handle_and_shared_node_hijack_refusal() {
        let tmp = TempLayout::new("multi-profile");
        let layout = &tmp.layout;
        assert!(list_wallet_profiles(layout).is_empty());

        // First profile with handle auto-links unclaimed `node/pay_to.pub` and saves `.pending_handle`:
        let alice =
            create_profile_wallet(layout, Some("@alice.xcr"), "alice-secret-123", false).unwrap();
        assert_eq!(active_profile_name(layout), "alice");
        assert_eq!(
            active_wallet_path(layout),
            layout.root.join("wallets").join("alice.wallet")
        );
        assert!(pending_handle_path(&active_wallet_path(layout)).is_file());
        assert!(layout.node_dir().join(PAY_TO_FILE).is_file());
        let alice_status = status_at(layout);
        assert!(alice_status.reward_line.contains(&alice.address));

        // Second profile on the same machine gets isolated keys & pending handle without hijacking `pay_to`:
        let bob = create_profile_wallet(layout, Some("bob"), "bob-secret-4567", false).unwrap();
        assert_ne!(alice.address, bob.address);
        assert_eq!(active_profile_name(layout), "bob");
        assert_eq!(list_wallet_profiles(layout), vec!["alice", "bob"]);
        let bob_pending =
            xcr_secrets::read_owner_only_file(&pending_handle_path(&active_wallet_path(layout)))
                .unwrap();
        assert_eq!(String::from_utf8(bob_pending).unwrap().trim(), "bob");
        // `pay_to` must STILL point to Alice:
        assert!(status_at(layout).reward_line.contains(&alice.address));

        // Bob attempting `pay_this_wallet` without owner override MUST be refused:
        let bob_pin = ZeroizingPassphrase::new("bob-secret-4567".to_owned());
        let hijack = pay_this_wallet(layout, &bob_pin);
        assert!(hijack.is_err());
        assert!(status_at(layout).reward_line.contains(&alice.address));

        // Watch-only `mine-to` also refuses to overwrite Alice's locked reward target:
        assert!(watch_and_mine_handle(layout, "@mallory.xcr").is_err());

        // Switching back to Alice restores Alice's active identity and allows owner re-save:
        let switched = switch_wallet_profile(layout, "@alice.xcr").unwrap();
        assert_eq!(switched, "alice");
        let alice_pin = ZeroizingPassphrase::new("alice-secret-123".to_owned());
        let (ident, _) = account_identity(layout, &alice_pin).unwrap();
        assert_eq!(ident, alice.address);
        assert!(pay_this_wallet(layout, &alice_pin).is_ok());

        // Explicit `force_owner` override permits administrative reassignment to Bob:
        switch_wallet_profile(layout, "bob").unwrap();
        assert!(pay_this_wallet_with_override(layout, &bob_pin, true).is_ok());
        assert!(status_at(layout).reward_line.contains(&bob.address));

        // Switching to a nonexistent or path-traversal profile fails cleanly:
        assert!(switch_wallet_profile(layout, "missing_user").is_err());
        assert!(switch_wallet_profile(layout, "../escape").is_err());
    }

    #[test]
    fn watch_and_mine_handle_creates_zero_private_keys_on_disk() {
        let tmp = TempLayout::new("watch-handle");
        let layout = &tmp.layout;
        assert!(watch_and_mine_handle(layout, "not a handle!").is_err());

        let msg = watch_and_mine_handle(layout, "Sam").unwrap();
        assert!(msg.contains("@sam.xcr"));
        assert!(msg.contains("0 private keys on disk"));
        let pay_to_bytes =
            xcr_secrets::read_owner_only_file(&layout.node_dir().join("pay_to")).unwrap();
        assert_eq!(String::from_utf8(pay_to_bytes).unwrap().trim(), "@sam.xcr");
        assert!(!layout.root.join("wallet.xcr").exists());
        assert!(list_wallet_profiles(layout).is_empty());
        assert!(status_at(layout).reward_line.contains("@sam.xcr"));
    }

    #[test]
    fn verify_backup_dry_run_checks_match_mismatch_and_invalid_with_zero_disk_mutation() {
        let tmp = TempLayout::new("verify-backup");
        let layout = &tmp.layout;

        let active = create_wallet(layout, "active-passphrase1", false).unwrap();
        let active_pin = ZeroizingPassphrase::new("active-passphrase1".to_owned());

        // Build a second distinct valid seed in memory (never written to `layout`):
        let other_seed = xcr_sdk::new_master_seed();
        let other_words = xcr_sdk::encode_mnemonic_24(&other_seed);

        // Also export the `RS(44,36)` Century Backup plate for the active wallet:
        let wallet_file =
            xcr_wallet::WalletFile::with_passphrase(layout.wallet_file(), active_pin.clone());
        let (_century_uri, century_plate) =
            xcr_wallet::cli_export_century_backup(&wallet_file).unwrap();

        let bytes_before = xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap();
        let root_entries_before: Vec<_> = fs::read_dir(&layout.root)
            .unwrap()
            .filter_map(|e| e.ok().map(|d| d.file_name()))
            .collect();

        // 1. Matching 24-word mnemonic:
        let ok_words = verify_backup_dry_run(layout, Some(&active_pin), &active.words).unwrap();
        assert_eq!(ok_words.matches_active, Some(true));
        assert_eq!(ok_words.derived_address, active.address);
        assert_eq!(
            Some(ok_words.short_code.as_str()),
            active.short_code.as_deref()
        );

        // 1b. Matching numbered 24-word recovery card & `RS(44,36)` Century Backup plate:
        let ok_card = verify_backup_dry_run(layout, Some(&active_pin), &active.card).unwrap();
        assert_eq!(ok_card.matches_active, Some(true));
        let ok_plate = verify_backup_dry_run(layout, Some(&active_pin), &century_plate).unwrap();
        assert_eq!(ok_plate.matches_active, Some(true));

        // 2. Valid phrase belonging to a different wallet -> `Some(false)`:
        let mismatch = verify_backup_dry_run(layout, Some(&active_pin), &other_words).unwrap();
        assert_eq!(mismatch.matches_active, Some(false));
        assert_ne!(mismatch.derived_address, active.address);
        assert!(mismatch.summary.contains("MISMATCH"));

        // 3. Invalid phrase -> `Err`:
        assert!(
            verify_backup_dry_run(layout, Some(&active_pin), "not a valid recovery phrase")
                .is_err()
        );

        // Zero disk mutation invariant:
        assert_eq!(
            xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap(),
            bytes_before
        );
        let root_entries_after: Vec<_> = fs::read_dir(&layout.root)
            .unwrap()
            .filter_map(|e| e.ok().map(|d| d.file_name()))
            .collect();
        assert_eq!(root_entries_before, root_entries_after);
    }

    #[test]
    fn recent_activity_lines_handles_empty_state_and_strips_terminal_escapes() {
        let tmp = TempLayout::new("activity-history");
        let layout = &tmp.layout;
        let _created = create_wallet(layout, "history-passphrase1", false).unwrap();
        let pin = ZeroizingPassphrase::new("history-passphrase1".to_owned());

        // Empty-state handling:
        let empty = recent_activity_lines(layout, &pin, 20).unwrap();
        assert!(empty.is_empty());
        assert_eq!(recent_activity_lines(layout, &pin, 0).unwrap().len(), 0);

        // Wrong PIN refuses cleanly:
        let bad_pin = ZeroizingPassphrase::new("wrong-passphrase".to_owned());
        assert!(recent_activity_lines(layout, &bad_pin, 10).is_err());

        // Write an AEAD-encrypted history entry containing hostile ANSI/OSC52/BiDi sequences:
        let (master, role, _, _) = unlock_active_wallet(layout, &pin).unwrap();
        let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
            master.as_bytes(),
            layout.network_profile(),
        );
        let hostile_memo = "\x1b]52;c;cHduZWQ=\x07\x1b[31m\u{202e}Flat White\nReceipt";
        let hostile_ref = "\x1b[2Jtx_deadbeef1234";
        append_history_dedup(
            &layout.wallet_file(),
            layout.network_profile(),
            net_seed.as_bytes(),
            role,
            "received",
            Amount::from_credits(12).unwrap(),
            hostile_ref,
            hostile_memo,
        )
        .unwrap();
        // Duplicate `(kind, reference)` must not double-append:
        append_history_dedup(
            &layout.wallet_file(),
            layout.network_profile(),
            net_seed.as_bytes(),
            role,
            "received",
            Amount::from_credits(12).unwrap(),
            hostile_ref,
            hostile_memo,
        )
        .unwrap();

        let lines = recent_activity_lines(layout, &pin, 10).unwrap();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(
            line.contains("Received +12.000000000000 XCR"),
            "line={line}"
        );
        assert!(line.contains("Flat White Receipt"), "line={line}");
        assert!(!line.contains('\x1b'), "ANSI escape leaked: {line:?}");
        assert!(!line.contains('\u{202e}'), "BiDi control leaked: {line:?}");
        assert!(
            !line.chars().any(char::is_control),
            "control char leaked: {line:?}"
        );
    }

    #[test]
    fn sweep_node_wallet_handles_missing_corrupt_same_seed_and_offline_node() {
        let tmp = TempLayout::new("sweep-node");
        let layout = &tmp.layout;

        let pin = ZeroizingPassphrase::new("sweep-passphrase1".to_owned());
        // No user wallet yet:
        assert_eq!(
            sweep_node_wallet(layout, &pin).unwrap_err(),
            "No wallet yet."
        );

        create_wallet(layout, "sweep-passphrase1", false).unwrap();

        // Missing `node.wallet` file:
        let missing = sweep_node_wallet(layout, &pin).unwrap_err();
        assert!(missing.contains("node.wallet"), "err={missing}");

        // Wrong PIN rejected before reading `node.wallet`:
        let wrong_pin = ZeroizingPassphrase::new("wrong-passphrase".to_owned());
        assert!(
            sweep_node_wallet(layout, &wrong_pin)
                .unwrap_err()
                .contains("PIN")
        );

        // Corrupt `node.wallet` header (owner-only) rejected cleanly:
        xcr_secrets::write_owner_only_file(&layout.node_dir().join("node.wallet"), b"BADMAGIC1234")
            .unwrap();
        let corrupt = sweep_node_wallet(layout, &pin).unwrap_err();
        assert!(corrupt.contains("XCRSEED1"), "err={corrupt}");

        // Valid `XCRSEED1` `node.wallet` (owner-only), but local node is offline -> `START_NODE`:
        let mut valid_node_wallet = Vec::with_capacity(40);
        valid_node_wallet.extend_from_slice(&xcr_wallet::WALLET_FILE_MAGIC);
        valid_node_wallet.extend_from_slice(&xcr_sdk::new_master_seed());
        xcr_secrets::write_owner_only_file(
            &layout.node_dir().join("node.wallet"),
            &valid_node_wallet,
        )
        .unwrap();
        let offline = sweep_node_wallet(layout, &pin).unwrap_err();
        assert_eq!(offline, START_NODE);
    }

    #[test]
    fn duress_decoy_session_isolates_handles_history_and_stealth_cursor_sidecars() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("duress-h3");
        let layout = &tmp.layout;

        let real_pass = "real-vault-passphrase-1";
        let decoy_pin = "decoy-duress-pin-99";
        let real = create_profile_wallet(layout, Some("@realowner.xcr"), real_pass, false).unwrap();
        let wallet_path = active_wallet_path(layout);
        promote_pending_handle(&wallet_path, "realowner").unwrap();

        // Install a second decoy slot inside the same `XCRENC06` wallet file:
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pin,
            Some(&decoy_words),
        )
        .expect("install duress decoy slot");

        let real_pw = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pw = ZeroizingPassphrase::new(decoy_pin.to_owned());

        let (real_master, real_role, real_addr_str, real_addr) =
            unlock_active_wallet(layout, &real_pw).unwrap();
        let (decoy_master, decoy_role, decoy_addr_str, decoy_addr) =
            unlock_active_wallet(layout, &decoy_pw).unwrap();

        assert_eq!(real_role, SlotRole::Guarded);
        assert!(decoy_role.is_decoy());
        assert_eq!(real_addr_str, real.address);
        assert_ne!(real_addr, decoy_addr);
        assert_ne!(real_addr_str, decoy_addr_str);

        // 1. Real wallet handle badge is visible for real role, hidden for decoy role:
        assert_eq!(
            active_handle_badge(layout).as_deref(),
            Some("@realowner.xcr")
        );
        assert_eq!(
            active_handle_badge_for_role(layout, real_role).as_deref(),
            Some("@realowner.xcr")
        );
        assert_eq!(active_handle_badge_for_role(layout, decoy_role), None);

        // 2. `receive_address` hides real wallet's handle under decoy PIN:
        let real_recv = receive_address(layout, &real_pw).unwrap();
        assert_eq!(real_recv.handle.as_deref(), Some("@realowner.xcr"));
        let decoy_recv = receive_address(layout, &decoy_pw).unwrap();
        assert_eq!(decoy_recv.address, decoy_addr_str);
        assert_eq!(decoy_recv.handle, None);

        // 3. `export_active_watch_descriptor` under decoy PIN never leaks real handle hint:
        let decoy_watch_uri =
            crate::watch_only::export_active_watch_descriptor(layout, decoy_pin).unwrap();
        let decoy_watch =
            crate::watch_only::WatchOnlyDescriptor::from_uri(&decoy_watch_uri).unwrap();
        assert_eq!(decoy_watch.account_address, decoy_addr);
        assert_eq!(decoy_watch.handle, None);

        // 4. Activity history: real entries invisible to decoy, decoy appends are no-ops:
        let real_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            real_master.as_bytes(),
            layout.network_profile(),
        );
        let decoy_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            decoy_master.as_bytes(),
            layout.network_profile(),
        );
        append_history_dedup(
            &wallet_path,
            layout.network_profile(),
            real_net.as_bytes(),
            real_role,
            "received",
            Amount::from_credits(50).unwrap(),
            "tx_real_secret_1",
            "real salary",
        )
        .unwrap();
        append_history_dedup(
            &wallet_path,
            layout.network_profile(),
            decoy_net.as_bytes(),
            decoy_role,
            "sent",
            Amount::from_credits(1).unwrap(),
            "tx_decoy_noop",
            "decoy memo",
        )
        .unwrap();
        let real_hist =
            recent_activity_lines_with_seed(layout, &real_master, real_role, 10).unwrap();
        assert_eq!(real_hist.len(), 1);
        assert!(real_hist[0].contains("real salary"));

        let decoy_hist =
            recent_activity_lines_with_seed(layout, &decoy_master, decoy_role, 10).unwrap();
        assert!(decoy_hist.is_empty(), "decoy must never see real .history");

        // 5. Passive stealth scan under decoy PIN advances in-memory cursor without creating or
        //    mutating `<wallet>.stealthcursor` on disk, and real scan persists owner-only cursor:
        let cursor_path = xcr_wallet::sidecar_path_for_network(
            &wallet_path,
            layout.network_profile(),
            "stealthcursor",
        );
        assert!(!cursor_path.exists());

        let mut server =
            DatagramEndpoint::bind_loopback(0xc3f1, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        layout.ensure_dirs().unwrap();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let other_meta = xcr_crypto::StealthKeypair::from_seed(&[0x55; 32]).meta_address();
        let (other_out, _, _) =
            xcr_crypto::derive_stealth_output_with_memo_key(&other_meta, &[0x21; 32]).unwrap();
        let records = [(
            other_out.one_time_address,
            Amount::from_credits(3).unwrap(),
            other_out.ephemeral_pub,
            other_out.view_tag,
            Vec::new(),
            other_out.kem_ciphertext.clone(),
            other_out.janus_tag,
            other_out.out_ciphertext.clone(),
        )];

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_from_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let seen_bg = Arc::clone(&seen_from_seqs);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(1),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::GetNetworkTelemetry => NodeRpcResponse::NetworkTelemetry {
                        epoch: xcr_primitives::EpochId(1),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                        connected_peers: 1,
                        active_miners: 1,
                        peers_seen_24h: 1,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(7).unwrap(),
                        nonce: 0,
                        daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::GetStealthOutputsSince { from_seq, .. } => {
                        seen_bg.lock().unwrap().push(from_seq);
                        let start = (from_seq as usize).min(records.len());
                        NodeRpcResponse::StealthOutputsSince {
                            outputs: records[start..].to_vec(),
                            next_seq: records.len() as u64,
                            total_seq: records.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::ResolveHandle { .. }
                    | NodeRpcRequest::RegisterOrTransferHandle { .. } => {
                        panic!("decoy session must NEVER resolve or register real pending handles");
                    }
                    _ => NodeRpcResponse::Error("unexpected".to_owned()),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // Also seed a `.pending_handle` file on disk temporarily during decoy active balance_line
        // to prove decoy NEVER queries, registers, or promotes real `.pending_handle` even when
        // `allow_handle_spend == true`:
        xcr_secrets::write_owner_only_file(&pending_handle_path(&wallet_path), b"secretpending\n")
            .unwrap();

        // Decoy tick 1 (seed, active), tick 2 (passphrase, passive), tick 3 (seed): cursor advances
        // in RAM (0 -> 1) with ZERO `.stealthcursor` written and ZERO handle RPCs!
        let decoy_bal_1 = balance_line_with_seed(layout, &decoy_master, decoy_role).unwrap();
        assert_eq!(decoy_bal_1, "Balance: 7.000000000000 XCR");
        assert!(
            !cursor_path.exists(),
            "decoy session must NEVER write .stealthcursor sidecar on disk"
        );
        assert!(
            pending_handle_path(&wallet_path).is_file(),
            "decoy session must NEVER delete or promote .pending_handle"
        );
        let _ = fs::remove_file(pending_handle_path(&wallet_path));
        let decoy_bal_2 = balance_line_passive(layout, &decoy_pw).unwrap();
        assert_eq!(decoy_bal_2, "Balance: 7.000000000000 XCR");
        assert!(
            !cursor_path.exists(),
            "passphrase decoy balance_line_passive must NEVER write .stealthcursor"
        );
        let decoy_scan_3 =
            scan_and_claim_passive_with_seed(layout, &decoy_master, decoy_role, None).unwrap();
        assert_eq!(decoy_scan_3.scanned, 0);
        assert_eq!(decoy_scan_3.next_seq, 1);
        assert!(!cursor_path.exists());

        // Real wallet tick 1 (seed), tick 2 (passphrase), tick 3 (seed): cursor persists owner-only
        // on disk (0 -> 1) and never rescans page 0!
        let real_bal_1 = balance_line_passive_with_seed(layout, &real_master, real_role).unwrap();
        assert_eq!(real_bal_1, "Balance: 7.000000000000 XCR");
        assert!(cursor_path.is_file());
        assert!(xcr_secrets::is_owner_only(&cursor_path));
        let real_bal_2 = balance_line_passive(layout, &real_pw).unwrap();
        assert_eq!(real_bal_2, "Balance: 7.000000000000 XCR");
        let real_scan_3 =
            scan_and_claim_passive_with_seed(layout, &real_master, real_role, None).unwrap();
        assert_eq!(real_scan_3.scanned, 0);
        assert_eq!(real_scan_3.next_seq, 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(*seen_from_seqs.lock().unwrap(), vec![0, 1, 1, 0, 1, 1]);
    }

    #[test]
    fn handle_registration_uses_fresh_nonzero_random_salt_and_distinct_tx_ids() {
        let keys = [0x42u8; 32];
        let (norm1, req1) =
            build_handle_register_request(NetworkProfile::TestnetBeta, &keys, "alice")
                .expect("build handle req 1");
        let (norm2, req2) =
            build_handle_register_request(NetworkProfile::TestnetBeta, &keys, "alice")
                .expect("build handle req 2");
        assert_eq!(norm1, "alice");
        assert_eq!(norm2, "alice");

        let (
            NodeRpcRequest::RegisterOrTransferHandle {
                tx_id: tx1,
                salt: salt1,
                fee: fee1,
                actor: owner1,
                stealth_uri: uri1,
                ..
            },
            NodeRpcRequest::RegisterOrTransferHandle {
                tx_id: tx2,
                salt: salt2,
                fee: fee2,
                ..
            },
        ) = (req1, req2)
        else {
            panic!("expected RegisterOrTransferHandle requests");
        };

        assert_ne!(salt1, [0u8; 16], "M5: handle salt must not be all-zero");
        assert_ne!(salt2, [0u8; 16], "M5: handle salt must not be all-zero");
        assert_ne!(
            salt1, salt2,
            "M5: successive registrations must use distinct salts"
        );
        assert_ne!(tx1, tx2, "M5: distinct salts must yield distinct tx_ids");
        assert_eq!(fee1, xcr_sdk::registration_fee_for_handle("alice"));
        assert_eq!(fee2, xcr_sdk::registration_fee_for_handle("alice"));

        let expected_tx1 = xcr_sdk::handle_register_digest(
            &NetworkProfile::TestnetBeta.chain_domain(),
            "alice",
            &owner1,
            &uri1,
            fee1,
            &salt1,
        );
        assert_eq!(tx1, expected_tx1);
    }

    #[test]
    fn untrusted_rpc_strings_strip_ansi_escapes_and_bidi_controls() {
        let hostile = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\x1b[H\u{202e}spoofed\nline";
        assert_eq!(
            format_balance(NodeRpcResponse::Error(hostile.to_owned())),
            "Balance: spoofed line"
        );
        assert_eq!(
            refusal(hostile),
            "The node refused the payment: spoofed line"
        );
    }

    #[test]
    fn refusal_shows_the_node_message_and_a_private_receipt_says_private() {
        let refused = PaySent {
            route: PayRoute::Private,
            shield: None,
            answer: NodeRpcResponse::FastPayReceipt {
                accepted: false,
                tx_id: Hash32::ZERO,
                finality_latency_ms: 0,
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                new_state_root: Hash32::ZERO,
                message: "daily limit".to_owned(),
            },
            confirmed_in: Duration::from_secs(0),
        };
        let text = describe_sent(&refused);
        assert!(text.contains("refused"));
        assert!(text.contains("daily limit"));

        let private = PaySent {
            route: PayRoute::Private,
            shield: None,
            answer: NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: Hash32::ZERO,
                amount: DEFAULT_TX_FEE,
                new_state_root: Hash32::ZERO,
                message: String::new(),
            },
            confirmed_in: Duration::from_secs(0),
        };
        assert_eq!(describe_sent(&private), "Sent privately.");
    }

    #[test]
    fn mainnet_skips_faucet_note_new_wallet_debug_redacts_and_send_rejects_bidi() {
        let tmp = TempLayout::new("mainnet-security");
        let layout = &tmp.layout;
        layout.set_network_name("mainnet").unwrap();

        let created = create_wallet(layout, "mainnet-passphrase-1", false).unwrap();
        assert_eq!(created.note, MAINNET_ACCOUNT_NOTE);
        let debug_str = format!("{created:?}");
        assert!(debug_str.contains("[REDACTED]"), "debug={debug_str}");
        assert!(!debug_str.contains(&created.words));
        assert!(!debug_str.contains(&created.card));

        let unreg = format_balance_with_stealth(
            NetworkProfile::Mainnet,
            NodeRpcResponse::AccountInfo {
                found: false,
                balance: Amount::ZERO,
                nonce: 0,
                daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
            },
            0,
            0,
        );
        assert!(unreg.contains("0.000000000000 XCR"), "unreg={unreg}");
        assert!(unreg.contains("receiving XCR activates"), "unreg={unreg}");
        assert!(!unreg.contains("registers once the node is running"));

        let pin = ZeroizingPassphrase::new("mainnet-passphrase-1".to_owned());
        assert!(
            send_payment(layout, &pin, "@alice.xcr", "1.0", "ok\u{202e}spoof")
                .unwrap_err()
                .contains("BiDi")
        );
        assert!(
            send_payment(layout, &pin, "@alice.xcr", "1.0", "tag\u{e0041}")
                .unwrap_err()
                .contains("BiDi")
        );
    }

    #[test]
    fn slh_dsa_256s_rotation_escape_recovery_stateless_guardian_and_decoy_isolation() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint, GuardianKeyWire};
        use xcr_sdk::guardian_keys::GuardianRecord;
        use xcr_sdk::key_rotation::{KeyRecord, escape_keypair_shake256};

        use crate::profiles::{
            active_account_binding, active_account_binding_for_role, active_account_scheme,
            active_account_scheme_badge, active_account_scheme_for_role, switch_wallet_profile,
        };

        let tmp = TempLayout::new("slh-guardian-s5");
        let layout = &tmp.layout;
        let real_pass = "slh-real-passphrase-1";
        let decoy_pass = "slh-decoy-passphrase-9";
        let target_pass = "slh-target-passphrase-2";

        // Create a second target profile for cross-profile `SLH-DSA-256s` rotation before
        // switching back to the primary profile `@vaultowner.xcr`:
        let _target_created =
            create_profile_wallet(layout, Some("@slhtarget.xcr"), target_pass, false).unwrap();
        let target_pin = ZeroizingPassphrase::new(target_pass.to_owned());
        let (target_master, _, _, _) = unlock_active_wallet(layout, &target_pin).unwrap();

        let _created =
            create_profile_wallet(layout, Some("@vaultowner.xcr"), real_pass, false).unwrap();
        let wallet_path = active_wallet_path(layout);

        // Install duress decoy slot inside the same XCRENC06 file:
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pass,
            Some(&decoy_words),
        )
        .expect("install duress decoy");

        let real_pin = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());
        let (real_master, real_role, _, real_genesis_addr) =
            unlock_active_wallet(layout, &real_pin).unwrap();
        let (decoy_master, decoy_role, _, _) = unlock_active_wallet(layout, &decoy_pin).unwrap();
        assert!(!real_role.is_decoy());
        assert!(decoy_role.is_decoy());

        let network = layout.network_profile();
        let real_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(real_master.as_bytes(), network);
        let target_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(target_master.as_bytes(), network);
        let expected_slh_pk =
            xcr_sdk::slh_dsa_256s_account_keypair(real_net.as_bytes()).public_key();
        let expected_target_slh_pk =
            xcr_sdk::slh_dsa_256s_account_keypair(target_net.as_bytes()).public_key();
        let expected_shake_root = escape_keypair_shake256(real_net.as_bytes())
            .public_key()
            .root;

        // Before rotation: Genesis Hybrid65 scheme.
        assert_eq!(active_account_scheme(layout), xcr_sdk::ACCOUNT_SCHEME);
        assert_eq!(active_account_binding(layout), None);

        let key_record_state: Arc<Mutex<Option<KeyRecord>>> = Arc::new(Mutex::new(None));
        let guardian_state: Arc<Mutex<Option<GuardianRecord>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let mut server =
            DatagramEndpoint::bind_loopback(0xc5f1, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        layout.ensure_dirs().unwrap();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let kr_bg = Arc::clone(&key_record_state);
        let gd_bg = Arc::clone(&guardian_state);
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(1_000),
                        circulating_supply: Amount::from_credits(1_000_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 10,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetKeyRecord { account } => {
                        let rec = if account == real_genesis_addr {
                            *kr_bg.lock().unwrap()
                        } else {
                            None
                        };
                        NodeRpcResponse::KeyRecordInfo {
                            account,
                            record: rec,
                        }
                    }
                    NodeRpcRequest::RotateAccountKey(wire) => {
                        if wire.account != real_genesis_addr {
                            NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: Hash32::ZERO,
                                message: "account not found".into(),
                            }
                        } else {
                            assert_eq!(wire.new_pubkey.scheme, SignatureScheme::SlhDsa256s);
                            if wire.generation == 1 {
                                assert_eq!(wire.new_pubkey, expected_slh_pk);
                            } else {
                                assert_eq!(wire.generation, 2);
                                assert_eq!(wire.new_pubkey, expected_target_slh_pk);
                            }
                            let mut g = kr_bg.lock().unwrap();
                            let prev = *g;
                            *g = Some(KeyRecord {
                                active_pubkey: wire.new_pubkey,
                                generation: wire.generation,
                                escape_root: prev.and_then(|p| p.escape_root),
                                escape_signed_only: prev.is_some_and(|p| p.escape_signed_only),
                            });
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: Hash32::from_bytes([0xaa; 32]),
                                amount: Amount::ZERO,
                                new_state_root: Hash32::from_bytes([0x22; 32]),
                                message: "rotated".into(),
                            }
                        }
                    }
                    NodeRpcRequest::RegisterEscapeKey(reg) => {
                        if reg.account != real_genesis_addr {
                            NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: reg.tx_id,
                                amount: Amount::ZERO,
                                new_state_root: Hash32::ZERO,
                                message: "account not found".into(),
                            }
                        } else {
                            assert_eq!(reg.escape_root, expected_shake_root);
                            assert!(reg.escape_signed_only);
                            let mut g = kr_bg.lock().unwrap();
                            let prev_gen = g.map_or(0, |r| r.generation);
                            let active_pk = g.map_or(reg.pubkey, |r| r.active_pubkey);
                            *g = Some(KeyRecord {
                                active_pubkey: active_pk,
                                generation: prev_gen,
                                escape_root: Some(reg.escape_root),
                                escape_signed_only: reg.escape_signed_only,
                            });
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: reg.tx_id,
                                amount: reg.fee,
                                new_state_root: Hash32::from_bytes([0x23; 32]),
                                message: "escape registered".into(),
                            }
                        }
                    }
                    NodeRpcRequest::GetGuardianKey { owner } => {
                        let wire = match (owner == real_genesis_addr)
                            .then(|| *gd_bg.lock().unwrap())
                            .flatten()
                        {
                            Some(r) => GuardianKeyWire {
                                owner,
                                registered: true,
                                generation: r.generation,
                                root: r.root,
                                active_from_unix: r.active_from_unix,
                                previous_root: r.previous_root,
                            },
                            None => GuardianKeyWire {
                                owner,
                                registered: false,
                                generation: 0,
                                root: Hash32::ZERO,
                                active_from_unix: 0,
                                previous_root: Hash32::ZERO,
                            },
                        };
                        NodeRpcResponse::GuardianKeyRecord(wire)
                    }
                    NodeRpcRequest::RegisterGuardianKey(reg) => {
                        if reg.owner != real_genesis_addr {
                            NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: reg.tx_id,
                                amount: Amount::ZERO,
                                new_state_root: Hash32::ZERO,
                                message: "account not found".into(),
                            }
                        } else {
                            let mut guard = gd_bg.lock().unwrap();
                            let next = GuardianRecord::after_registration(
                                guard.as_ref(),
                                reg.generation,
                                reg.new_root,
                                reg.active_from_unix,
                            )
                            .expect("valid guardian record");
                            *guard = Some(next);
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: reg.tx_id,
                                amount: Amount::ZERO,
                                new_state_root: Hash32::from_bytes([0x24; 32]),
                                message: "guardian registered".into(),
                            }
                        }
                    }
                    other => panic!("unexpected RPC in slh/guardian test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Decoy PIN targets ONLY its own isolated decoy account (never `real_genesis_addr` or
        //    real sidecars) and NEVER emits a decoy-only "unavailable for this session" oracle (`HI-30`):
        for err in [
            rotate_account_to_slh_dsa_256s(layout, &decoy_pin, None).unwrap_err(),
            register_escape_key_shake256(layout, &decoy_pin, true).unwrap_err(),
            rotate_account_with_escape_key(layout, &decoy_pin, None, SignatureScheme::SlhDsa256s)
                .unwrap_err(),
            register_stateless_guardian(layout, &decoy_pin, None).unwrap_err(),
        ] {
            assert!(
                !err.contains("unavailable for this session"),
                "HI-30 decoy oracle leaked: {err}"
            );
        }
        assert_eq!(active_account_binding(layout), None);
        assert!(
            !layout.root.join("guardian").exists(),
            "decoy guardian attempt must never create primary guardian dir"
        );

        // 2. Register FORS-SHAKE256 escape key with `--escape-only` (`escape_signed_only = true`),
        //    then rotate directly via `rotate_account_with_escape_key` to `SLH-DSA-256s` (`0x07`)!
        let esc_reg = register_escape_key_shake256(layout, &real_pin, true)
            .expect("register FORS-SHAKE256 escape key");
        assert!(esc_reg.contains("FORS-SHAKE256") && esc_reg.contains("escape-signed-only"));

        let esc_rot =
            rotate_account_with_escape_key(layout, &real_pin, None, SignatureScheme::SlhDsa256s)
                .expect("escape-only rotation to SLH-DSA-256s");
        assert!(esc_rot.contains("SLH-DSA-256s (0x07)"));

        // Verify scheme detection & decoy isolation after rotation:
        assert_eq!(active_account_scheme(layout), SignatureScheme::SlhDsa256s);
        assert_eq!(
            active_account_scheme_for_role(layout, real_role),
            SignatureScheme::SlhDsa256s
        );
        assert_eq!(
            active_account_scheme_for_role(layout, decoy_role),
            xcr_sdk::ACCOUNT_SCHEME
        );
        assert_eq!(active_account_binding_for_role(layout, decoy_role), None);
        let badge = active_account_scheme_badge(layout, real_role);
        assert!(badge.contains("SLH-DSA-256s (0x07)") && badge.contains("gen 1"));
        assert!(!active_account_scheme_badge(layout, decoy_role).contains("SLH-DSA-256s"));

        // Re-syncing binding via `sync_account_binding` returns gen 1 SlhDsa256s for real PIN:
        let synced = sync_account_binding(layout, &real_pin).expect("sync binding");
        assert_eq!(synced.account_address, real_genesis_addr);
        assert_eq!(synced.active_scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(synced.generation, 1);

        // 3. Register `StatelessGuardianKey` (`SLH-DSA-256s`), check status summary, and sign!
        let g_msg = register_stateless_guardian(layout, &real_pin, None)
            .expect("register stateless SLH-DSA-256s guardian");
        assert!(g_msg.contains("unlimited"));

        let g_summary = guardian_status_summary_with_seed(layout, &real_master, real_role)
            .expect("guardian status summary");
        assert!(g_summary.is_stateless);
        assert!(g_summary.can_rotate_proactively);
        assert!(!g_summary.low_signatures_warning);
        assert_eq!(
            g_summary.signatures_left,
            Some(STATELESS_GUARDIAN_UNLIMITED_SIGNATURES)
        );
        assert!(g_summary.summary.contains("Stateless PQ"));

        // Decoy guardian status stays isolated (NoneRegistered, never leaks real guardian):
        let decoy_g = guardian_status_summary_with_seed(layout, &decoy_master, decoy_role)
            .expect("decoy guardian summary");
        assert_eq!(decoy_g.status, GuardianStatus::NoneRegistered);
        assert!(!decoy_g.is_stateless);

        let (g_pk, g_sig) =
            authorize_stateless_guardian(layout, &real_pin, b"cancel-vault-emergency")
                .expect("authorize stateless guardian");
        assert_eq!(g_pk.scheme, SignatureScheme::SlhDsa256s);
        let stored_rec = guardian_state.lock().unwrap().unwrap();
        assert!(xcr_sdk::StatelessGuardianKey::verify_against_record(
            &stored_rec,
            now_unix(),
            b"cancel-vault-emergency",
            &g_sig
        ));

        // 3b. Direct `rotate_account_to_slh_dsa_256s` respects `escape_signed_only`, rejects
        //     rotating to the identical active key, and succeeds rotating `SLH-DSA-256s` gen 1 ->
        //     a second profile `@slhtarget.xcr` (`gen 2`) once `escape_signed_only` is cleared:
        assert!(rotate_account_to_slh_dsa_256s(layout, &real_pin, None).is_err());
        {
            let mut g = key_record_state.lock().unwrap();
            if let Some(ref mut r) = *g {
                r.escape_signed_only = false;
            }
        }
        let same_key_err = rotate_account_to_slh_dsa_256s(layout, &real_pin, None).unwrap_err();
        assert!(
            same_key_err.contains("same key"),
            "expected same-key refusal: {same_key_err}"
        );
        let rot2 = rotate_account_to_slh_dsa_256s(
            layout,
            &real_pin,
            Some(("@slhtarget.xcr", &target_pin)),
        )
        .expect("cross-profile direct SLH-DSA-256s rotation");
        assert!(rot2.contains("SLH-DSA-256s (0x07)"));
        switch_wallet_profile(layout, "@slhtarget.xcr").expect("switch to target profile");
        let target_binding = active_account_binding(layout).expect("target accountbinding saved");
        assert_eq!(target_binding.account_address, real_genesis_addr);
        assert_eq!(target_binding.active_scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(target_binding.generation, 2);
        switch_wallet_profile(layout, "@vaultowner.xcr").expect("switch back to owner profile");

        // 4. Verify legacy WOTS+ `< 100` leaves warning helper (`[S5-C4]`):
        let low_wots = summarize_guardian_status(GuardianStatus::Ready {
            generation: 1,
            signatures_left: 42,
        });
        assert!(!low_wots.is_stateless);
        assert!(low_wots.low_signatures_warning);
        assert!(low_wots.can_rotate_proactively);
        assert!(
            low_wots.summary.contains("WARNING") && low_wots.summary.contains("42"),
            "low_wots={}",
            low_wots.summary
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn u128_payment_announce_errors_reannounce_stealth_v4_birthday_and_suite04_sync() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("u128-v4-bday-s04");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        let reject_announce = Arc::new(AtomicBool::new(false));
        let announce_attempts = Arc::new(AtomicUsize::new(0));
        let saw_compact_u128 = Arc::new(AtomicBool::new(false));
        let saw_slh_compact_sig = Arc::new(AtomicBool::new(false));
        let fetched_stealth_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let expected_slh_pub: Arc<Mutex<Option<PublicKey>>> = Arc::new(Mutex::new(None));
        let stealth_headers_slot: Arc<Mutex<Vec<xcr_p2p::rpc::CompactStealthHeaderWire>>> =
            Arc::new(Mutex::new(Vec::new()));
        let stealth_records_slot: Arc<Mutex<Vec<xcr_p2p::rpc::StealthOutputRecordV3>>> =
            Arc::new(Mutex::new(Vec::new()));
        let serve_bad_suite = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));

        let mut server =
            DatagramEndpoint::bind_loopback(0xc5f2, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let rej_bg = Arc::clone(&reject_announce);
        let att_bg = Arc::clone(&announce_attempts);
        let u128_bg = Arc::clone(&saw_compact_u128);
        let slh_bg = Arc::clone(&saw_slh_compact_sig);
        let slh_pub_bg = Arc::clone(&expected_slh_pub);
        let sh_bg = Arc::clone(&stealth_headers_slot);
        let sr_bg = Arc::clone(&stealth_records_slot);
        let fseq_bg = Arc::clone(&fetched_stealth_seqs);
        let bad_suite_bg = Arc::clone(&serve_bad_suite);
        let stop_bg = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(55_000),
                        circulating_supply: Amount::from_credits(10_000_000_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 100,
                        state_root: Hash32::from_bytes([0x44; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetPqPoolCompactHeaders { start_index, .. } => {
                        NodeRpcResponse::PqPoolCompactHeaders {
                            total_notes: 987_654,
                            start_index,
                            headers: Vec::new(),
                        }
                    }
                    NodeRpcRequest::RegisterAccount { .. } => NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: Hash32::ZERO,
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "registered".into(),
                    },
                    NodeRpcRequest::PublishStealthAddress { .. } => {
                        NodeRpcResponse::StealthAddressPublished { id: Hash32::ZERO }
                    }
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(5_000_000_000).unwrap(),
                        nonce: 7,
                        daily_limit: Amount::from_credits(5_000_000_000).unwrap(),
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay {
                        tx,
                        bulletproof_672,
                        ..
                    } => {
                        if let xcr_primitives::TransactionKind::FastTransfer { amount, .. } =
                            &tx.kind
                            && amount.bits() > u128::from(u64::MAX)
                        {
                            assert!(
                                bulletproof_672.is_empty(),
                                "u128 payments > u64::MAX must route via 0-byte compact proof"
                            );
                            u128_bg.store(true, Ordering::Relaxed);
                        }
                        if let Some(pk) = *slh_pub_bg.lock().unwrap()
                            && tx.signature_bytes.len() == xcr_sdk::SLH_DSA_256S_WIRE_SIG_BYTES
                        {
                            xcr_sdk::verify_agile_account_message(
                                &pk,
                                tx.id.as_bytes(),
                                &tx.signature_bytes,
                            )
                            .expect("SLH-DSA-256s compact signature must verify");
                            slh_bg.store(true, Ordering::Relaxed);
                        }
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 25,
                            fee_worker: Amount::from_bits(5),
                            fee_burned: Amount::from_bits(2),
                            new_state_root: Hash32::from_bytes([0x55; 32]),
                            message: "accepted".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        att_bg.fetch_add(1, Ordering::Relaxed);
                        if rej_bg.load(Ordering::Relaxed) {
                            NodeRpcResponse::Error("rate limited".into())
                        } else {
                            NodeRpcResponse::AckStealthAnnounce
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince {
                        since_seq, limit, ..
                    } => {
                        let hdrs = sh_bg.lock().unwrap();
                        let start = (since_seq as usize).min(hdrs.len());
                        let end = (start + (limit as usize).min(4)).min(hdrs.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: hdrs[start..end].to_vec(),
                            next_seq: end as u64,
                            total_seq: hdrs.len() as u64,
                            has_more: end < hdrs.len(),
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        fseq_bg.lock().unwrap().extend_from_slice(&seqs);
                        let recs = sr_bg.lock().unwrap();
                        let out = seqs
                            .into_iter()
                            .filter_map(|s| recs.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: out }
                    }
                    NodeRpcRequest::GetRecursiveCheckpoint {
                        from_epoch,
                        to_epoch,
                    } => {
                        if bad_suite_bg.load(Ordering::Relaxed) {
                            NodeRpcResponse::RecursiveCheckpoint {
                                found: true,
                                proof_suite_id: 0x01,
                                from_epoch,
                                to_epoch: to_epoch.unwrap_or(55_000),
                                state_root: Hash32::from_bytes([0x44; 32]),
                                committee_root: Hash32::from_bytes([0x77; 32]),
                                checkpoint_bytes: vec![0x01, 0x02, 0x03],
                            }
                        } else {
                            NodeRpcResponse::RecursiveCheckpoint {
                                found: true,
                                proof_suite_id: xcr_sdk::PROOF_SUITE_RECURSIVE_STARK,
                                from_epoch,
                                to_epoch: to_epoch.unwrap_or(55_000),
                                state_root: Hash32::from_bytes([0x44; 32]),
                                committee_root: Hash32::from_bytes([0x77; 32]),
                                checkpoint_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
                            }
                        }
                    }
                    other => panic!("unexpected RPC in u128/v4/s04 test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Newly created wallet automatically persists live `(birthday_epoch, start_note_index)`:
        let pass = "treasury-pass-1234";
        let _w = create_wallet(layout, pass, false).expect("create wallet online");
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        assert_eq!(
            wallet_birthday_epoch(layout, &pin).expect("load birthday"),
            Some((55_000, 987_654))
        );
        set_active_wallet_birthday_epoch(layout, &pin, 60_000, 1_000_000).expect("update birthday");
        assert_eq!(
            wallet_birthday_epoch(layout, &pin).expect("load updated birthday"),
            Some((60_000, 1_000_000))
        );

        // 2. Stealth V4 (`ML-KEM-1024 + SHAKE256 + SLH-DSA-256s`) URI & view key round-trip:
        let (master, role, _, acct_addr) = unlock_active_wallet(layout, &pin).unwrap();
        let (meta_v4, uri_v4) = stealth_address_v4(layout, &pin).expect("stealth_address_v4");
        let (meta_v4_seed, uri_v4_seed) = stealth_address_v4_with_seed(layout, &master);
        assert_eq!(meta_v4, meta_v4_seed);
        assert_eq!(uri_v4, uri_v4_seed);
        assert_eq!(
            xcr_wallet::stealth::parse_stealth_v4_uri(&uri_v4),
            Some(meta_v4)
        );
        let (out_v4, ss_v4, mk_v4) =
            xcr_wallet::stealth::derive_stealth_payment_v4_for_uri(&uri_v4, None)
                .expect("derive V4 payment");
        let vk_v4 = stealth_view_key_v4(layout, &pin).expect("stealth_view_key_v4");
        let (got_ss, got_mk) = vk_v4.scan_and_open_v4(&out_v4).expect("V4 view key opens");
        assert_eq!(&got_ss, ss_v4.as_bytes());
        assert_eq!(&got_mk, mk_v4.as_bytes());

        // 3. Multi-billion `u128` payment (`2,500,000,000.123456789012 XCR` > `u64::MAX`!):
        let huge_amt = xcr_sdk::parse_decimal_xcr("2500000000.123456789012").unwrap();
        assert!(huge_amt.bits() > u128::from(u64::MAX));
        assert_eq!(format_exact_xcr(huge_amt), "2500000000.123456789012 XCR");

        let rcpt_meta = xcr_sdk::stealth_keypair(&[0x73; 32]).meta_address();
        let rcpt_uri = rcpt_meta.to_uri();
        let sent_msg = send_payment(
            layout,
            &pin,
            &rcpt_uri,
            "2500000000.123456789012",
            "institutional settlement",
        )
        .expect("u128 multi-billion payment succeeds");
        assert_eq!(sent_msg, "Sent privately (2500000000.123456789012 XCR).");
        assert!(saw_compact_u128.load(Ordering::Relaxed));

        // 3b. Compact payment under explicit `SLH-DSA-256s` `RotatedAccountBinding`:
        let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
            master.as_bytes(),
            layout.network_profile(),
        );
        *expected_slh_pub.lock().unwrap() =
            Some(xcr_sdk::slh_dsa_256s_account_keypair(net_seed.as_bytes()).public_key());
        let slh_binding = RotatedAccountBinding {
            account_address: acct_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        };
        let slh_msg = send_compact_payment_for_account(
            layout,
            &pin,
            &slh_binding,
            &rcpt_uri,
            "25000000",
            "post-lattice settlement",
        )
        .expect("SLH-DSA-256s u128 compact send");
        assert!(slh_msg.contains("25000000.000000000000 XCR") && slh_msg.contains("SLH-DSA-256s"));
        assert!(saw_slh_compact_sig.load(Ordering::Relaxed));

        // 4. Surfaced `AnnounceStealthOutputV3` failure (NEVER swallowed) + `reannounce_stealth_output`:
        reject_announce.store(true, Ordering::Relaxed);
        announce_attempts.store(0, Ordering::Relaxed);
        let ann_err = send_payment(layout, &pin, &rcpt_uri, "1.0", "must surface announce err")
            .expect_err("AnnounceStealthOutputV3 failure must be surfaced");
        assert!(
            ann_err.contains("AnnounceStealthOutputV3 failed"),
            "ann_err={ann_err}"
        );
        assert!(announce_attempts.load(Ordering::Relaxed) >= 3);

        reject_announce.store(false, Ordering::Relaxed);
        let (reann_out, _, reann_mk) =
            xcr_crypto::derive_stealth_output_with_memo_key(&rcpt_meta, &[0x84; 32]).unwrap();
        let reann_memo = xcr_crypto::seal_stealth_memo(&reann_mk, "reannounced");
        reannounce_stealth_output(layout, reann_out.to_bytes(), reann_memo)
            .expect("explicit reannounce succeeds");

        // 5. Streaming compact stealth header scan (`scan_and_claim_stealth_with_options`) & cursor reset:
        let my_meta = xcr_sdk::stealth_keypair(net_seed.as_bytes()).meta_address();
        let (my_out, _, my_mk) =
            xcr_crypto::derive_stealth_output_with_memo_key(&my_meta, &[0x95; 32]).unwrap();
        let my_enc_memo = xcr_crypto::seal_stealth_memo(&my_mk, "compact hit");
        let other_out = reann_out;
        {
            let mut hdrs = stealth_headers_slot.lock().unwrap();
            let mut recs = stealth_records_slot.lock().unwrap();
            for seq in 0..8u64 {
                if seq == 6 {
                    hdrs.push(xcr_p2p::rpc::CompactStealthHeaderWire {
                        seq,
                        view_tag: my_out.view_tag,
                        pq_view_tag: my_out.view_tag,
                        epoch_hint: 65_000,
                        short_digest: [my_out.one_time_address.0[0], my_out.one_time_address.0[1]],
                    });
                    recs.push((
                        my_out.one_time_address,
                        Amount::from_credits(3).unwrap(),
                        my_out.ephemeral_pub,
                        my_out.view_tag,
                        my_enc_memo.clone(),
                        my_out.kem_ciphertext.clone(),
                        my_out.janus_tag,
                        my_out.out_ciphertext.clone(),
                    ));
                } else {
                    hdrs.push(xcr_p2p::rpc::CompactStealthHeaderWire {
                        seq,
                        view_tag: my_out.view_tag.wrapping_add(1),
                        pq_view_tag: my_out.view_tag.wrapping_add(1),
                        epoch_hint: 10,
                        short_digest: [
                            other_out.one_time_address.0[0],
                            other_out.one_time_address.0[1],
                        ],
                    });
                    recs.push((
                        other_out.one_time_address,
                        Amount::from_credits(1).unwrap(),
                        other_out.ephemeral_pub,
                        other_out.view_tag,
                        Vec::new(),
                        other_out.kem_ciphertext.clone(),
                        other_out.janus_tag,
                        other_out.out_ciphertext.clone(),
                    ));
                }
            }
        }
        let scan_opts = StealthScanOptions {
            birthday_epoch: None, // auto-loaded from wallet birthday (60_000)!
            view_tag_filter: Some(my_out.view_tag),
            pq_view_tag_filter: Some(my_out.view_tag),
            max_headers_per_page: 4,
        };
        let scan_res = scan_and_claim_stealth_with_options(layout, &pin, false, &scan_opts)
            .expect("streaming compact stealth scan");
        assert_eq!(scan_res.scanned, 1);
        assert_eq!(
            scan_res.pending_bits,
            Amount::from_credits(3).unwrap().bits()
        );
        assert_eq!(scan_res.next_seq, 8);
        assert_eq!(*fetched_stealth_seqs.lock().unwrap(), vec![6u64]);

        let cursor_file = xcr_wallet::sidecar_path_for_network(
            &active_wallet_path(layout),
            layout.network_profile(),
            "stealthcursor",
        );
        assert!(cursor_file.is_file());
        // Decoy cursor reset must NOT delete real `.stealthcursor`:
        reset_active_stealth_cursor(layout, SlotRole::Decoy).unwrap();
        assert!(cursor_file.is_file());
        // Real cursor reset deletes `.stealthcursor`:
        reset_active_stealth_cursor(layout, role).unwrap();
        assert!(!cursor_file.is_file());

        // 6. Suite `0x04` recursive checkpoint sync (`sync_light_client_checkpoint`):
        let mut lc = MobileLightClient::from_pinned_genesis(Hash32::from_bytes([0x77; 32]))
            .expect("pinned light client");
        let suite_err = sync_light_client_checkpoint(layout, &mut lc, Some(55_000))
            .expect_err("non-0x04 suite must be rejected");
        assert!(
            suite_err.contains("non-0x04") || suite_err.contains("SECURITY ALERT"),
            "suite_err={suite_err}"
        );
        assert_eq!(lc.verifier().latest_epoch.0, 0);

        serve_bad_suite.store(false, Ordering::Relaxed);
        let bad_proof_err = sync_light_client_checkpoint(layout, &mut lc, Some(55_000))
            .expect_err("tampered Suite 0x04 bytes must fail closed");
        assert!(
            bad_proof_err.contains("SECURITY ALERT") || bad_proof_err.contains("rejected"),
            "bad_proof_err={bad_proof_err}"
        );
        assert_eq!(lc.verifier().latest_epoch.0, 0);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn wave_d2b_shielded_receive_balance_corrupt_policy_dutch_handle_sponsor_and_heartbeats() {
        let tmp = TempLayout::new("wave-d2b-ops");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let _w = create_profile_wallet(layout, Some("@nova.xcr"), "nova-secret-999", false)
            .expect("create wallet");
        let pin = ZeroizingPassphrase::new("nova-secret-999".to_owned());

        // 1. ReceiveInfo exposes `address/shielded:...` (`20 HIGH-02`):
        let recv = receive_address(layout, &pin).expect("receive_address");
        assert!(
            recv.shielded
                .as_deref()
                .is_some_and(|s| s.starts_with("address/shielded:")),
            "expected address/shielded:..., got {:?}",
            recv.shielded
        );

        // 2. Balance formatting surfaces Shielded Pool + Public Account clearly (`20 HIGH-02`):
        let bal_str = format_balance_with_pool_and_stealth(
            NetworkProfile::Mainnet,
            NodeRpcResponse::AccountInfo {
                found: true,
                balance: Amount::from_credits(10).unwrap(),
                nonce: 1,
                daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
            },
            Amount::from_credits(25).unwrap().bits(),
            0,
            0,
        );
        assert!(bal_str.contains("35.000000000000 XCR"), "bal={bal_str}");
        assert!(
            bal_str.contains("Shielded Pool: 25.000000000000 XCR"),
            "bal={bal_str}"
        );
        assert!(
            bal_str.contains("Public Account: 10.000000000000 XCR"),
            "bal={bal_str}"
        );

        // 3. Corrupt `pay_to.policy` fails closed on normal `pay_this_wallet` & `watch_and_mine_handle`,
        //    and `force_owner == true` atomically signs a valid replacement policy (`18 M-06`):
        let policy_path = layout.node_dir().join(PAY_TO_POLICY_FILE);
        xcr_secrets::write_owner_only_file(&policy_path, b"CORRUPT_POLICY_BYTES").unwrap();
        assert!(
            pay_this_wallet(layout, &pin).is_err(),
            "corrupt pay_to.policy must fail closed"
        );
        assert!(
            watch_and_mine_handle(layout, "@mallory.xcr").is_err(),
            "watch_and_mine_handle must fail closed on corrupt pay_to.policy"
        );
        pay_this_wallet_with_override(layout, &pin, true)
            .expect("force_owner must atomically sign/replace corrupt pay_to.policy");
        let reloaded = xcr_console_node::load_reward_policy_from_dir(&layout.node_dir())
            .expect("replaced pay_to.policy must verify cleanly")
            .expect("replaced pay_to.policy must exist");
        assert!(reloaded.verify());

        // 4. Launch-Month 50x Dutch decay handle fee on scarce 3-char handle at epoch 0 vs 1x post-decay (`20 HIGH-11`):
        let keys = [0x42u8; 32];
        let (_, _, req_launch) =
            build_handle_register_request_at_epoch(None, NetworkProfile::Mainnet, &keys, "xcr", 0)
                .expect("epoch 0 handle request");
        let (_, _, req_post) = build_handle_register_request_at_epoch(
            None,
            NetworkProfile::Mainnet,
            &keys,
            "xcr",
            xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
        )
        .expect("post-decay handle request");
        let (
            NodeRpcRequest::RegisterOrTransferHandle {
                fee: fee_launch, ..
            },
            NodeRpcRequest::RegisterOrTransferHandle { fee: fee_post, .. },
        ) = (req_launch, req_post)
        else {
            panic!("expected RegisterOrTransferHandle");
        };
        assert_eq!(fee_launch.bits(), fee_post.bits() * 50);

        // 5. `sent_result` returns `Err` for refused receipts (`18 M-07`):
        let refused = PaySent {
            route: PayRoute::Private,
            shield: None,
            answer: NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: xcr_primitives::Hash32::ZERO,
                amount: Amount::ZERO,
                new_state_root: xcr_primitives::Hash32::ZERO,
                message: "insufficient funds".to_owned(),
            },
            confirmed_in: Duration::from_millis(5),
        };
        assert!(sent_result(&refused).is_err());

        // 6. Fee sponsorship voucher round-trip & tamper rejection (`IFR-06`, delegated 100% to
        //    `xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire`):
        let beneficiary = Address::from_bytes([0x11; 32]);
        let beneficiary_str = xcr_crypto::format_payable_address(&beneficiary);
        let voucher_uri =
            issue_fee_sponsorship_voucher(layout, &pin, &beneficiary_str, "0.05", 3_600)
                .expect("issue sponsor voucher");
        assert!(voucher_uri.starts_with(SPONSOR_VOUCHER_PREFIX));
        let verified =
            verify_fee_sponsorship_voucher(layout, &voucher_uri).expect("verify sponsor voucher");
        assert_eq!(verified.beneficiary, beneficiary);
        assert_eq!(
            verified.max_fee_bits,
            xcr_sdk::parse_decimal_xcr("0.05").unwrap().bits()
        );
        let tampered = format!("{voucher_uri}ff");
        assert!(verify_fee_sponsorship_voucher(layout, &tampered).is_err());

        // 7. Pre-signed heartbeats export (`IFR-14`):
        let hb_path = layout.root.join("watch_only_heartbeats.hbs");
        let count = export_presigned_heartbeats(layout, &pin, 10_000, 1_440, 3, &hb_path)
            .expect("export 3 pre-signed heartbeats");
        assert_eq!(count, 3);
        let raw_hb = xcr_secrets::read_owner_only_file(&hb_path).expect("read heartbeat schedule");
        assert!(raw_hb.starts_with(b"XCRHBS01"));
    }

    #[test]
    fn sponsored_onboarding_rpcs_221_222_and_replace_escape_key_rpc_216_roundtrip() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_sdk::key_rotation::{KeyRecord, escape_keypair_shake256};

        let tmp = TempLayout::new("sponsored-221-222-replace-216");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        let sponsor_pass = "sponsor-pass-9999";
        let ben_pass = "beneficiary-pass-8888";
        let esc_new_pass = "escape-new-pass-7777";

        let _sp = create_profile_wallet(layout, Some("@sponsor.xcr"), sponsor_pass, false).unwrap();
        let _ben = create_profile_wallet(layout, Some("@newcomer.xcr"), ben_pass, false).unwrap();
        let _new_esc =
            create_profile_wallet(layout, Some("@escnew.xcr"), esc_new_pass, false).unwrap();

        let sp_pin = ZeroizingPassphrase::new(sponsor_pass.to_owned());
        let ben_pin = ZeroizingPassphrase::new(ben_pass.to_owned());
        let esc_new_pin = ZeroizingPassphrase::new(esc_new_pass.to_owned());

        switch_wallet_profile(layout, "@newcomer.xcr").unwrap();
        let (ben_master, _, ben_addr_str, ben_addr) =
            unlock_active_wallet(layout, &ben_pin).unwrap();
        let ben_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            ben_master.as_bytes(),
            layout.network_profile(),
        );
        let old_escape_root = escape_keypair_shake256(ben_net.as_bytes())
            .public_key()
            .root;

        switch_wallet_profile(layout, "@escnew.xcr").unwrap();
        let (esc_new_master, _, _, _) = unlock_active_wallet(layout, &esc_new_pin).unwrap();
        let esc_new_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            esc_new_master.as_bytes(),
            layout.network_profile(),
        );
        let new_escape_root = escape_keypair_shake256(esc_new_net.as_bytes())
            .public_key()
            .root;

        // Sponsor issues a canonical `xcrsponsor1:` voucher for newcomer:
        switch_wallet_profile(layout, "@sponsor.xcr").unwrap();
        let voucher_uri =
            issue_fee_sponsorship_voucher(layout, &sp_pin, &ben_addr_str, "10.0", 3_600)
                .expect("sponsor issues voucher");

        // Switch to newcomer and spin up mock RPC node accepting 221, 222, and 216:
        switch_wallet_profile(layout, "@newcomer.xcr").unwrap();
        let mut server =
            DatagramEndpoint::bind_loopback(0xc6b1, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let saw_221 = Arc::new(AtomicUsize::new(0));
        let saw_222 = Arc::new(AtomicUsize::new(0));
        let saw_216 = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let s221 = Arc::clone(&saw_221);
        let s222 = Arc::clone(&saw_222);
        let s216 = Arc::clone(&saw_216);
        let stop_bg = Arc::clone(&stop);
        let key_record_slot: Arc<Mutex<Option<KeyRecord>>> = Arc::new(Mutex::new(None));
        let kr_bg = Arc::clone(&key_record_slot);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(50_000),
                        circulating_supply: Amount::from_credits(1_000_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::SponsoredRegisterAccount {
                        address,
                        sponsor_voucher_bytes,
                        ..
                    } => {
                        assert_eq!(address, ben_addr);
                        let v = SponsoredFeeVoucherWire::decode(&sponsor_voucher_bytes)
                            .expect("valid wire voucher");
                        assert_eq!(v.beneficiary, ben_addr);
                        s221.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0x21; 32]),
                            amount: Amount::ZERO,
                            new_state_root: Hash32::from_bytes([0x22; 32]),
                            message: "sponsored account ok".into(),
                        }
                    }
                    NodeRpcRequest::SponsoredRegisterOrTransferHandle {
                        normalized_name,
                        actor,
                        sponsor_voucher_bytes,
                        ..
                    } => {
                        assert_eq!(normalized_name, "newcomer");
                        assert_eq!(actor, ben_addr);
                        assert!(SponsoredFeeVoucherWire::decode(&sponsor_voucher_bytes).is_some());
                        s222.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0x22; 32]),
                            amount: Amount::ZERO,
                            new_state_root: Hash32::from_bytes([0x23; 32]),
                            message: "sponsored handle ok".into(),
                        }
                    }
                    NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: *kr_bg.lock().unwrap(),
                    },
                    NodeRpcRequest::RegisterEscapeKey(reg) => {
                        assert_eq!(reg.account, ben_addr);
                        assert_eq!(reg.escape_root, old_escape_root);
                        *kr_bg.lock().unwrap() = Some(KeyRecord {
                            active_pubkey: reg.pubkey,
                            generation: 0,
                            escape_root: Some(reg.escape_root),
                            escape_signed_only: reg.escape_signed_only,
                        });
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: reg.tx_id,
                            amount: reg.fee,
                            new_state_root: Hash32::from_bytes([0x24; 32]),
                            message: "escape registered".into(),
                        }
                    }
                    NodeRpcRequest::ReplaceEscapeKey(rep) => {
                        assert_eq!(rep.account, ben_addr);
                        assert_eq!(rep.old_escape_root, old_escape_root);
                        assert_eq!(rep.new_escape_root, new_escape_root);
                        s216.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: rep.tx_id,
                            amount: rep.fee,
                            new_state_root: Hash32::from_bytes([0x25; 32]),
                            message: "escape replaced".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. RPC 221 (`sponsored_register_account`):
        let acct_msg = sponsored_register_account(layout, &ben_pin, &voucher_uri, Some("500.0"))
            .expect("RPC 221 sponsored_register_account");
        assert!(
            acct_msg.contains("Sponsored account registered"),
            "{acct_msg}"
        );
        assert_eq!(saw_221.load(Ordering::Relaxed), 1);

        // 2. RPC 222 (`sponsored_register_handle`):
        let hdl_msg =
            sponsored_register_handle(layout, &ben_pin, "@newcomer.xcr", &voucher_uri, None)
                .expect("RPC 222 sponsored_register_handle");
        assert!(hdl_msg.contains("@newcomer.xcr"), "{hdl_msg}");
        assert_eq!(saw_222.load(Ordering::Relaxed), 1);

        // 3. RPC 216 (`replace_escape_key`): register first, then replace with `@escnew.xcr`!
        register_escape_key_shake256(layout, &ben_pin, false).expect("register initial escape key");
        let rep_msg = replace_escape_key(layout, &ben_pin, "@escnew.xcr", &esc_new_pin, true)
            .expect("RPC 216 replace_escape_key");
        assert!(rep_msg.contains("FORS-SHAKE256-32x8"), "{rep_msg}");
        assert_eq!(saw_216.load(Ordering::Relaxed), 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn pay_this_wallet_pre_stages_mainnet_key_and_policy_for_launch_night_cutover_c_c08() {
        let tmp = TempLayout::new("ops-c-c08-cutover");
        let pre_launch = xcr_console_node::MAINNET_GENESIS_UNIX - 3_600;
        let layout = &tmp.layout.clone().with_clock_unix(pre_launch);
        layout.set_network_name_at("auto", pre_launch).unwrap();
        let pass = "cutover-mainnet-key-99";
        let _w = create_wallet(layout, pass, false).expect("create wallet");
        let pin = ZeroizingPassphrase::new(pass.to_owned());

        // 1. `pay_this_wallet` on Testnet/auto writes Testnet key to node-testnet/pay_to.pub
        //    AND pre-stages the distinct Mainnet-derived key with ChainDomain::Mainnet tag:
        let msg = pay_this_wallet(layout, &pin).expect("pay_this_wallet on auto/testnet");
        assert!(msg.contains("reward address"));

        let testnet_dir = layout.node_dir_for_network("testnet");
        let mainnet_dir = layout.node_dir_for_network("mainnet");

        let testnet_pub_bytes =
            xcr_secrets::read_owner_only_file(&testnet_dir.join(PAY_TO_FILE)).unwrap();
        let testnet_pk = pay_to_pubkey(&testnet_pub_bytes).expect("testnet pubkey");

        let staged_pub_bytes = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_FILE),
        )
        .expect("staged mainnet_pay_to.pub must exist");
        let staged_pk = pay_to_pubkey(&staged_pub_bytes).expect("staged mainnet pubkey");
        let staged_domain = String::from_utf8(
            xcr_secrets::read_owner_only_file(
                &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_DOMAIN_FILE),
            )
            .expect("staged mainnet_pay_to.domain must exist"),
        )
        .unwrap();
        xcr_console_node::verify_reward_chain_domain_tag(&staged_domain, NetworkProfile::Mainnet)
            .expect("staged domain must attest NetworkProfile::Mainnet");

        let mainnet_session =
            WalletSessionService::new(active_wallet_path(layout), NetworkProfile::Mainnet)
                .unlock(&pin)
                .expect("unlock mainnet session");
        let expected_mainnet_pk = mainnet_session.active_account().public_key();
        assert_eq!(
            staged_pk, expected_mainnet_pk,
            "staged Mainnet pay_to.pub must match the Mainnet-derived account pubkey"
        );
        assert_ne!(
            staged_pk, testnet_pk,
            "Mainnet pay_to.pub must NEVER equal the Testnet-derived pubkey"
        );

        // 2. Also verify `pay_this_wallet_with_override(..., true)` replaces a corrupt policy AND
        //    stages a valid Mainnet-signed `mainnet_pay_to.policy` + `.domain`:
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(PAY_TO_POLICY_FILE),
            b"CORRUPT_POLICY",
        )
        .unwrap();
        pay_this_wallet_with_override(layout, &pin, true)
            .expect("force_owner replaces corrupt policy and stages Mainnet policy");
        let staged_pol_bytes = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_FILE),
        )
        .expect("staged mainnet_pay_to.policy must exist");
        let staged_pol_domain = String::from_utf8(
            xcr_secrets::read_owner_only_file(
                &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
            )
            .expect("staged mainnet_pay_to.policy.domain must exist"),
        )
        .unwrap();
        let verified_staged_pol =
            xcr_console_node::verify_staged_mainnet_policy(&staged_pol_bytes, &staged_pol_domain)
                .expect("staged Mainnet policy verifies");
        assert_eq!(verified_staged_pol.owner_pubkey, expected_mainnet_pk);

        // 3. Launch-Night cutover promotes the true Mainnet key + policy into `node-mainnet/`:
        let migrated =
            xcr_console_node::migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
                .expect("migrate cutover");
        assert!(migrated.copied_pay_to_pub);
        assert!(migrated.copied_pay_to_owner);
        assert!(migrated.copied_pay_to_policy);

        let promoted_pub =
            xcr_secrets::read_owner_only_file(&mainnet_dir.join(PAY_TO_FILE)).unwrap();
        assert_eq!(pay_to_pubkey(&promoted_pub), Some(expected_mainnet_pk));
        let promoted_pol = xcr_console_node::load_reward_policy_from_dir(&mainnet_dir)
            .unwrap()
            .expect("promoted mainnet pay_to.policy");
        assert_eq!(promoted_pol.owner_pubkey, expected_mainnet_pk);
    }

    #[test]
    fn mine_to_handle_pre_stages_and_auto_cuts_over_to_mainnet_pay_to_pub() {
        let tmp = TempLayout::new("ops-hi33-mine-to-cutover");
        let pre_launch = xcr_console_node::MAINNET_GENESIS_UNIX - 3_600;
        let layout = &tmp.layout.clone().with_clock_unix(pre_launch);
        layout.set_network_name_at("auto", pre_launch).unwrap();

        let msg = watch_and_mine_handle(layout, "@Alice.XCR")
            .expect("zero-secret mine-to on TestnetBeta/auto");
        assert!(msg.contains("@alice.xcr"), "msg={msg}");

        let testnet_dir = layout.node_dir_for_network("testnet");
        let mainnet_dir = layout.node_dir_for_network("mainnet");

        // Pre-staged Mainnet files exist with Mainnet ChainDomain attestation:
        let staged_pub = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_FILE),
        )
        .expect("mine-to must pre-stage mainnet_pay_to.pub");
        assert_eq!(staged_pub, pay_to_handle_bytes("alice").unwrap());

        // Launch-Night cutover promotes `@alice.xcr` straight into `node-mainnet/pay_to.pub`:
        let migrated =
            xcr_console_node::migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
                .expect("cutover migration");
        assert!(migrated.copied_pay_to_pub);
        let promoted = xcr_secrets::read_owner_only_file(&mainnet_dir.join(PAY_TO_FILE)).unwrap();
        assert_eq!(promoted, b"@alice.xcr");
        assert_eq!(
            xcr_console_node::read_pay_to_target(&mainnet_dir),
            Some(xcr_contracts::reward_policy::RewardTarget::Handle(
                "alice".to_owned()
            ))
        );
    }

    #[test]
    fn restore_wallet_with_replace_exhaustively_wipes_all_stale_sidecars() {
        let tmp = TempLayout::new("ops-restore-wipe-sidecars");
        let layout = &tmp.layout;
        let _w1 = create_wallet(layout, "restore-old-pass-1", false).unwrap();
        let wallet_path = active_wallet_path(layout);
        let network = layout.network_profile();

        // Populate stale sidecars across multiple SidecarKind families:
        let binding_p = xcr_wallet::SidecarKind::AccountBinding.path_for(&wallet_path, network);
        let cursor_p = xcr_wallet::SidecarKind::StealthCursor.path_for(&wallet_path, network);
        let pending_p = xcr_wallet::SidecarKind::StealthPending.path_for(&wallet_path, network);
        let rootpin_p = xcr_wallet::SidecarKind::RootPin.path_for(&wallet_path, network);
        let fors_dir = xcr_wallet::SidecarKind::ForsLeaves.path_for(&wallet_path, network);
        xcr_secrets::write_owner_only_file(&binding_p, b"old-binding").unwrap();
        xcr_secrets::write_owner_only_file(&cursor_p, b"old-cursor").unwrap();
        xcr_secrets::write_owner_only_file(&pending_p, b"old-pending").unwrap();
        xcr_secrets::write_owner_only_file(&rootpin_p, b"old-rootpin").unwrap();
        xcr_secrets::ensure_owner_only_dir(&fors_dir).unwrap();
        xcr_secrets::write_owner_only_file(&fors_dir.join("leaf0"), b"used").unwrap();

        // HI-34: Populate `wallets/state/<slug>` for BOTH default AND sibling profile `"bob"`:
        let default_state = crate::profiles::active_profile_state_dir(layout).unwrap();
        let old_swap_secret = default_state.join("swap_secrets.dat");
        xcr_secrets::write_owner_only_file(&old_swap_secret, b"stale-swap-secret").unwrap();
        let bob_state = crate::profiles::profile_state_dir(layout, "bob");
        xcr_secrets::ensure_owner_only_dir(&bob_state).unwrap();
        let bob_swap_secret = bob_state.join("swap_secrets.dat");
        xcr_secrets::write_owner_only_file(&bob_swap_secret, b"bob-swap-secret").unwrap();

        let fresh_seed = xcr_sdk::new_master_seed();
        let fresh_words = xcr_sdk::encode_mnemonic_24(&fresh_seed);
        restore_wallet(layout, &fresh_words, "restore-new-pass-2", true)
            .expect("restore_wallet replace");

        assert!(!binding_p.exists(), "stale .accountbinding must be wiped");
        assert!(!cursor_p.exists(), "stale .stealthcursor must be wiped");
        assert!(!pending_p.exists(), "stale .stealthpending must be wiped");
        assert!(!rootpin_p.exists(), "stale .rootpin must be wiped");
        assert!(!fors_dir.exists(), "stale .fors-leaves dir must be wiped");
        assert!(
            !default_state.exists(),
            "HI-34: restore_wallet(replace=true) must wipe wallets/state/<slug>"
        );
        assert!(
            bob_swap_secret.is_file(),
            "wiping default profile state must leave sibling profile bob untouched"
        );

        // Also verify `create_wallet(..., replace=true)` and `create_profile_wallet(..., replace=true)` wipe state:
        let default_state_2 = crate::profiles::active_profile_state_dir(layout).unwrap();
        xcr_secrets::write_owner_only_file(&default_state_2.join("offline-default.dat"), b"old")
            .unwrap();
        create_wallet(layout, "create-replace-pass-3", true).expect("create_wallet replace");
        assert!(
            !default_state_2.exists(),
            "HI-34: create_wallet(replace=true) must wipe wallets/state/default"
        );

        let _alice = create_profile_wallet(layout, Some("@alice.xcr"), "alice-pass-1", false)
            .expect("create alice");
        let alice_state = crate::profiles::active_profile_state_dir(layout).unwrap();
        xcr_secrets::write_owner_only_file(&alice_state.join("swap_secrets.dat"), b"alice-old")
            .unwrap();
        create_profile_wallet(layout, Some("@alice.xcr"), "alice-pass-2", true)
            .expect("create_profile_wallet replace");
        assert!(
            !alice_state.exists(),
            "HI-34: create_profile_wallet(replace=true) must wipe wallets/state/alice"
        );
        assert!(bob_swap_secret.is_file());
    }

    #[test]
    fn stealth_scan_without_claim_tracks_pending_seq_so_subsequent_claim_never_skips() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("ops-stealth-no-skip");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let pass = "stealth-pending-99";
        let _w = create_wallet(layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (master, _, _, acct_addr) = unlock_active_wallet(layout, &pin).unwrap();
        let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
            master.as_bytes(),
            layout.network_profile(),
        );
        let meta = xcr_sdk::stealth_keypair(net_seed.as_bytes()).meta_address();
        let (out0, _, mk0) =
            xcr_crypto::derive_stealth_output_with_memo_key(&meta, &[0x61; 32]).unwrap();
        let memo0 = xcr_crypto::seal_stealth_memo(&mk0, "never-skip-me");

        let birthday_epoch = wallet_birthday_epoch(layout, &pin)
            .ok()
            .flatten()
            .map_or(0, |(e, _)| e);
        let header0 = xcr_p2p::rpc::CompactStealthHeaderWire {
            seq: 0,
            view_tag: out0.view_tag,
            pq_view_tag: out0.view_tag,
            epoch_hint: u32::try_from(birthday_epoch.saturating_add(1)).unwrap_or(u32::MAX),
            short_digest: [out0.one_time_address.0[0], out0.one_time_address.0[1]],
        };
        let record0: xcr_p2p::rpc::StealthOutputRecordV3 = (
            out0.one_time_address,
            Amount::from_credits(4).unwrap(),
            out0.ephemeral_pub,
            out0.view_tag,
            memo0,
            out0.kem_ciphertext.clone(),
            out0.janus_tag,
            out0.out_ciphertext.clone(),
        );

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6d9, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let claimed_count = Arc::new(AtomicUsize::new(0));
        let claimed_bg = Arc::clone(&claimed_count);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let headers = if since_seq == 0 {
                            vec![header0]
                        } else {
                            Vec::new()
                        };
                        NodeRpcResponse::StealthHeadersSince {
                            headers,
                            next_seq: 1,
                            total_seq: 1,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let mut records = Vec::new();
                        for s in seqs {
                            if s == 0 {
                                records.push((0, record0.clone()));
                            }
                        }
                        NodeRpcResponse::StealthAnnouncementsBySeq { records }
                    }
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address,
                        claimant_account,
                        ..
                    } => {
                        assert_eq!(one_time_address, out0.one_time_address);
                        assert_eq!(claimant_account, acct_addr);
                        claimed_bg.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount: Amount::from_credits(4).unwrap(),
                            new_account_balance: Amount::from_credits(4).unwrap(),
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "claimed".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // Pass 1: scan WITHOUT claiming (`claim_matches = false`): advances cursor to 1 AND records seq 0 in .stealthpending!
        let pass1 = scan_and_claim_stealth_with_options(
            layout,
            &pin,
            false,
            &StealthScanOptions::default(),
        )
        .expect("scan without claim");
        assert_eq!(pass1.pending_bits, Amount::from_credits(4).unwrap().bits());
        assert_eq!(pass1.settled_bits, 0);
        assert_eq!(pass1.next_seq, 1);
        assert_eq!(claimed_count.load(Ordering::Relaxed), 0);

        // Pass 2: scan WITH claiming (`claim_matches = true`): even though cursor is already 1,
        // `StealthSyncEngine` re-fetches pending seq 0 and claims the 4 XCR cleanly!
        let pass2 =
            scan_and_claim_stealth_with_options(layout, &pin, true, &StealthScanOptions::default())
                .expect("scan with claim");
        assert_eq!(pass2.settled_bits, Amount::from_credits(4).unwrap().bits());
        assert_eq!(pass2.pending_bits, 0);
        assert_eq!(claimed_count.load(Ordering::Relaxed), 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn pay_this_wallet_preserves_genesis_pubkey_for_in_place_slh_dsa_256s_and_refuses_cross_wallet_rotation()
     {
        let tmp = TempLayout::new("ops-high1-slh-payto");
        let pre_launch = xcr_console_node::MAINNET_GENESIS_UNIX - 3_600;
        let layout = &tmp.layout.clone().with_clock_unix(pre_launch);
        layout.set_network_name_at("auto", pre_launch).unwrap();
        let pass = "high1-slh-payto-99";
        let _w = create_profile_wallet(layout, Some("@miner.xcr"), pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let wallet_path = active_wallet_path(layout);

        let testnet_sess = WalletSessionService::new(&wallet_path, NetworkProfile::TestnetBeta)
            .unlock(&pin)
            .unwrap();
        let testnet_genesis_pk = xcr_sdk::account_keypair(testnet_sess.network_seed()).public_key();
        let mainnet_sess = WalletSessionService::new(&wallet_path, NetworkProfile::Mainnet)
            .unlock(&pin)
            .unwrap();
        let mainnet_genesis_pk = xcr_sdk::account_keypair(mainnet_sess.network_seed()).public_key();

        // Install in-place SLH-DSA-256s bindings on both Testnet and Mainnet:
        for (net, gen_addr) in [
            (NetworkProfile::TestnetBeta, testnet_genesis_pk.to_address()),
            (NetworkProfile::Mainnet, mainnet_genesis_pk.to_address()),
        ] {
            let mut s = WalletSessionService::new(&wallet_path, net)
                .unlock(&pin)
                .unwrap();
            s.save_account_binding(&xcr_sdk::RotatedAccountBinding {
                account_address: gen_addr,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 1,
            })
            .unwrap();
            // Sanity check: rotated SLH-DSA-256s pubkey hashes to a DIFFERENT address than genesis!
            assert_ne!(s.active_account().public_key().to_address(), gen_addr);
        }

        // 1. In-place rotated wallet MUST succeed with `force_owner = false` (no self-lockout!)
        //    and write `genesis_pk` into both `pay_to.pub` and staged `mainnet_pay_to.pub`:
        pay_this_wallet_with_override(layout, &pin, false)
            .expect("in-place SLH-DSA-256s rotated wallet must update pay_to without self-lockout");
        let testnet_dir = layout.node_dir_for_network("testnet");
        let saved_pub_bytes =
            xcr_secrets::read_owner_only_file(&testnet_dir.join(PAY_TO_FILE)).unwrap();
        let saved_pub = pay_to_pubkey(&saved_pub_bytes).expect("testnet pay_to.pub");
        assert_eq!(saved_pub, testnet_genesis_pk);
        assert_eq!(saved_pub.to_address(), testnet_genesis_pk.to_address());

        let staged_pub = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_FILE),
        )
        .unwrap();
        assert_eq!(staged_pub, pay_to_bytes(&mainnet_genesis_pk));

        // 2. Cross-wallet rotated account (`account_address != genesis_addr`) MUST fail closed
        //    directing the user to `@handle.xcr` routing (`mine-to` / `reward-split`):
        let mut s = WalletSessionService::new(&wallet_path, NetworkProfile::TestnetBeta)
            .unlock(&pin)
            .unwrap();
        s.save_account_binding(&xcr_sdk::RotatedAccountBinding {
            account_address: Address::from_bytes([0xcd; 32]),
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        })
        .unwrap();
        let err = pay_this_wallet_with_override(layout, &pin, true)
            .expect_err("cross-wallet rotated account must fail closed on direct pay_to.pub");
        assert!(
            err.contains("mine-to") || err.contains("reward-split"),
            "err={err}"
        );
    }

    #[test]
    fn decoy_session_fails_closed_for_sweep_node_wallet_and_fee_sponsorship_voucher() {
        let tmp = TempLayout::new("ops-medium3-decoy");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let real_pass = "real-medium3-pass-1";
        let decoy_pass = "decoy-medium3-pin-9";
        let _w = create_profile_wallet(layout, Some("@realowner.xcr"), real_pass, false).unwrap();
        let wallet_path = active_wallet_path(layout);

        // Install duress decoy slot:
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pass,
            Some(&decoy_words),
        )
        .unwrap();

        // Place a real `node.wallet` in node_dir to prove decoy never touches it:
        let node_wallet_path = layout.node_dir().join(NODE_WALLET_FILE);
        let mut raw_node = Vec::with_capacity(40);
        raw_node.extend_from_slice(b"XCRSEED1");
        raw_node.extend_from_slice(&[0x55u8; 32]);
        xcr_secrets::write_owner_only_file(&node_wallet_path, &raw_node).unwrap();

        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());
        let sweep_err = sweep_node_wallet(layout, &decoy_pin)
            .expect_err("decoy session must not sweep real node.wallet");
        // HI-30: Plausible deniability — must NOT leak a decoy-only "unavailable for this session" oracle!
        assert!(
            !sweep_err.contains("unavailable for this session"),
            "HI-30 decoy oracle leaked: {sweep_err}"
        );
        assert!(
            sweep_err.contains("No node.wallet file exists yet"),
            "expected normal missing-wallet message, got: {sweep_err}"
        );
        // Real `node.wallet` bytes remain completely untouched:
        assert_eq!(
            xcr_secrets::read_owner_only_file(&node_wallet_path).unwrap(),
            raw_node
        );

        // Decoy `pay_this_wallet` succeeds plausibly without mutating primary `layout.node_dir()/pay_to.pub`:
        let orig_pay_to =
            xcr_secrets::read_owner_only_file(&layout.node_dir().join(PAY_TO_FILE)).unwrap();
        let pay_msg = pay_this_wallet(layout, &decoy_pin)
            .expect("decoy pay_this_wallet returns plausible response");
        assert!(pay_msg.contains("reward address"), "pay_msg={pay_msg}");
        assert_eq!(
            xcr_secrets::read_owner_only_file(&layout.node_dir().join(PAY_TO_FILE)).unwrap(),
            orig_pay_to,
            "decoy pay_this_wallet must never overwrite primary layout.node_dir()/pay_to.pub"
        );

        // Decoy `issue_fee_sponsorship_voucher` against a direct address succeeds using the decoy
        // key (zero decoy-only oracle string) and NEVER touches primary `.handlepins`:
        let ben_addr = xcr_crypto::format_payable_address(&Address::from_bytes([0x44; 32]));
        let voucher = issue_fee_sponsorship_voucher(layout, &decoy_pin, &ben_addr, "0.01", 3600)
            .expect("decoy sponsor voucher issues plausibly under decoy key");
        assert!(voucher.starts_with(SPONSOR_VOUCHER_PREFIX));
        let sponsor_err =
            issue_fee_sponsorship_voucher(layout, &decoy_pin, "@target.xcr", "0.01", 3600)
                .expect_err("offline handle lookup fails normally");
        assert!(
            !sponsor_err.contains("unavailable for this session"),
            "HI-30 decoy oracle leaked: {sponsor_err}"
        );
        let pins_path =
            xcr_wallet::SidecarKind::HandlePins.path_for(&wallet_path, layout.network_profile());
        assert!(
            !pins_path.exists(),
            "decoy sponsorship must never create or touch primary .handlepins"
        );
    }

    #[test]
    fn submit_due_presigned_heartbeat_works_on_walletless_watch_only_machine() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        // Export a valid XCRHBS01 schedule from a separate wallet layout:
        let src_tmp = TempLayout::new("ops-m6-hbs-src");
        let src_pass = "hbs-owner-pass-99";
        let _w = create_wallet(&src_tmp.layout, src_pass, false).unwrap();
        let src_pin = ZeroizingPassphrase::new(src_pass.to_owned());
        let schedule_path = src_tmp.layout.root.join("schedule.hbs");
        let exported =
            export_presigned_heartbeats(&src_tmp.layout, &src_pin, 500, 120, 2, &schedule_path)
                .expect("export presigned heartbeats");
        assert_eq!(exported, 2);

        // Fresh walletless watch-only machine (`!has_active_wallet`):
        let relay_tmp = TempLayout::new("ops-m6-hbs-relay");
        let relay_layout = &relay_tmp.layout;
        relay_layout.ensure_dirs().unwrap();
        assert!(!has_active_wallet(relay_layout));

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c3, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&relay_layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&relay_layout.node_dir()),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(400),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    other => panic!("unexpected RPC in walletless heartbeat test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let msg = submit_due_presigned_heartbeat(relay_layout, &schedule_path)
            .expect("submit_due_presigned_heartbeat must succeed with zero wallet file on disk");
        assert!(msg.contains("No pre-signed heartbeat"), "msg={msg}");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn send_payment_free_transfer_uses_rotated_slh_dsa_256s_key_when_pool_closed() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("ops-high2-free-slh");
        let layout = &tmp.layout;
        layout.set_network_name("devnet").unwrap();
        layout.ensure_dirs().unwrap();
        let pass = "high2-free-pass-99";
        let _w = create_wallet(layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let wallet_path = active_wallet_path(layout);

        // Install an in-place SLH-DSA-256s binding on Devnet:
        let mut sess = WalletSessionService::new(&wallet_path, NetworkProfile::LocalDevnet)
            .unlock(&pin)
            .unwrap();
        let genesis_addr = xcr_sdk::account_keypair(sess.network_seed()).address();
        sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        })
        .unwrap();
        let expected_slh_pk = sess.active_account().public_key();
        assert_eq!(expected_slh_pk.scheme, SignatureScheme::SlhDsa256s);

        // Pre-authorize recipient in co-pilot shield so recipient_shield gate allows first send:
        let recipient = Address::from_bytes([0x33; 32]);
        let recipient_str = xcr_crypto::format_payable_address(&recipient);

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c4, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()).as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_scheme = Arc::new(Mutex::new(None::<SignatureScheme>));
        let seen_scheme_bg = Arc::clone(&seen_scheme);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(0),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::FreeDailyTransfer {
                        sender,
                        sender_pubkey,
                        amount,
                        ..
                    } => {
                        *seen_scheme_bg.lock().unwrap() = Some(sender_pubkey.scheme);
                        assert_eq!(sender, genesis_addr);
                        assert_eq!(sender_pubkey, expected_slh_pk);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0x77; 32]),
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "ok".into(),
                        }
                    }
                    other => panic!("unexpected RPC in high2 test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let svc = WalletSessionService::for_layout(layout);
        let wallet = open_wallet_for_layout(layout, &pin).unwrap();
        let sent_msg = send_public_free_transfer_for_wallet(
            &svc,
            &wallet,
            &pin,
            &recipient_str,
            Amount::from_credits(1).unwrap(),
            "rotated-free-send",
            server_addr,
        )
        .expect("send_public_free_transfer_for_wallet with rotated SLH-DSA-256s key must succeed");
        assert!(sent_msg.contains("Sent publicly"), "msg={sent_msg}");
        assert_eq!(
            *seen_scheme.lock().unwrap(),
            Some(SignatureScheme::SlhDsa256s),
            "free transfer MUST sign with rotated SLH-DSA-256s key, never revoked Hybrid65!"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn send_payment_public_when_pool_open_uses_rotated_slh_dsa_256s_key() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("ops-public-open-slh");
        let layout = &tmp.layout;
        layout.set_network_name("devnet").unwrap();
        layout.ensure_dirs().unwrap();
        let pass = "public-open-slh-pass-99";
        let _w = create_wallet(layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let wallet_path = active_wallet_path(layout);

        // Rotate in-place to SLH-DSA-256s on Devnet:
        let mut sess = WalletSessionService::new(&wallet_path, NetworkProfile::LocalDevnet)
            .unlock(&pin)
            .unwrap();
        let genesis_addr = xcr_sdk::account_keypair(sess.network_seed()).address();
        sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        })
        .unwrap();
        let expected_slh_pk = sess.active_account().public_key();
        assert_eq!(expected_slh_pk.scheme, SignatureScheme::SlhDsa256s);

        let recipient = Address::from_bytes([0x44; 32]);
        let recipient_str = xcr_crypto::format_payable_address(&recipient);

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c5, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()).as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_scheme = Arc::new(Mutex::new(None::<SignatureScheme>));
        let seen_scheme_bg = Arc::clone(&seen_scheme);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        // Epoch where shielded pool deposits are open on Devnet:
                        epoch: xcr_primitives::EpochId(100),
                        circulating_supply: Amount::from_credits(1_000_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 10,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, genesis_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(25).unwrap(),
                            daily_limit: Amount::from_credits(250).unwrap(),
                            nonce: 0,
                        }
                    }
                    NodeRpcRequest::FreeDailyTransfer {
                        sender,
                        sender_pubkey,
                        amount,
                        ..
                    } => {
                        *seen_scheme_bg.lock().unwrap() = Some(sender_pubkey.scheme);
                        assert_eq!(sender, genesis_addr);
                        assert_eq!(sender_pubkey, expected_slh_pk);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0x88; 32]),
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "ok".into(),
                        }
                    }
                    other => panic!("unexpected RPC in public-open-slh test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let msg = send_payment_with_choice(
            layout,
            &pin,
            &recipient_str,
            "1",
            "rotated-public-open",
            true,
        )
        .expect("explicit --public send on open pool must succeed with rotated SLH-DSA-256s key");
        assert!(msg.contains("Sent"), "msg={msg}");
        assert_eq!(
            *seen_scheme.lock().unwrap(),
            Some(SignatureScheme::SlhDsa256s),
            "cli_pay public free transfer MUST sign with rotated SLH-DSA-256s key!"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn cross_profile_rotated_slh_dsa_256s_guardian_registers_and_authorizes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint, GuardianKeyWire};

        let tmp = TempLayout::new("ops-cross-profile-guardian-slh");
        let layout = &tmp.layout;
        layout.set_network_name("devnet").unwrap();
        layout.ensure_dirs().unwrap();
        let pass = "cross-guard-pass-99";
        let _w = create_wallet(layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let wallet_path = active_wallet_path(layout);

        // Bind this wallet to a DIFFERENT cross-profile account address under SLH-DSA-256s:
        let rotated_account_addr = Address::from_bytes([0x9a; 32]);
        let mut sess = WalletSessionService::new(&wallet_path, NetworkProfile::LocalDevnet)
            .unlock(&pin)
            .unwrap();
        assert_ne!(
            xcr_sdk::account_keypair(sess.network_seed()).address(),
            rotated_account_addr
        );
        sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
            account_address: rotated_account_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        })
        .unwrap();
        let expected_slh_pk = sess.active_account().public_key();
        assert_eq!(expected_slh_pk.scheme, SignatureScheme::SlhDsa256s);

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c6, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()).as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let stored_guardian: Arc<Mutex<Option<xcr_sdk::guardian_keys::GuardianRecord>>> =
            Arc::new(Mutex::new(None));
        let stored_guardian_bg = Arc::clone(&stored_guardian);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetGuardianKey { owner } => {
                        assert_eq!(
                            owner, rotated_account_addr,
                            "guardian RPC must query the rotated account address"
                        );
                        let wire = match *stored_guardian_bg.lock().unwrap() {
                            Some(r) => GuardianKeyWire {
                                owner,
                                registered: true,
                                generation: r.generation,
                                root: r.root,
                                active_from_unix: r.active_from_unix,
                                previous_root: r.previous_root,
                            },
                            None => GuardianKeyWire {
                                owner,
                                registered: false,
                                generation: 0,
                                root: Hash32::ZERO,
                                active_from_unix: 0,
                                previous_root: Hash32::ZERO,
                            },
                        };
                        NodeRpcResponse::GuardianKeyRecord(wire)
                    }
                    NodeRpcRequest::RegisterGuardianKey(wire) => {
                        assert_eq!(wire.owner, rotated_account_addr);
                        assert_eq!(
                            wire.owner_pubkey, expected_slh_pk,
                            "RegisterGuardianKey MUST sign with rotated SLH-DSA-256s keypair!"
                        );
                        let mut guard = stored_guardian_bg.lock().unwrap();
                        let next = xcr_sdk::guardian_keys::GuardianRecord::after_registration(
                            guard.as_ref(),
                            wire.generation,
                            wire.new_root,
                            wire.active_from_unix,
                        )
                        .expect("valid guardian record");
                        *guard = Some(next);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: wire.tx_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "registered".into(),
                        }
                    }
                    other => panic!("unexpected RPC in cross-profile guardian test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let msg = register_stateless_guardian(layout, &pin, None)
            .expect("cross-profile rotated SLH-DSA-256s guardian registration must succeed");
        assert!(msg.contains("unlimited"), "msg={msg}");

        let (g_pk, g_sig) = authorize_stateless_guardian(layout, &pin, b"rotated-vault-cancel")
            .expect("cross-profile rotated guardian authorization must succeed");
        assert_eq!(g_pk.scheme, SignatureScheme::SlhDsa256s);
        let rec = stored_guardian.lock().unwrap().unwrap();
        assert!(xcr_sdk::StatelessGuardianKey::verify_against_record(
            &rec,
            now_unix(),
            b"rotated-vault-cancel",
            &g_sig
        ));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn rc1_h2_decoy_sponsorship_handle_lookup_uses_isolated_anchor_only() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let tmp = TempLayout::new("ops-rc1-h2-decoy-sponsor");
        let layout = &tmp.layout;
        let real_pass = "sponsor-real-pass-99";
        let decoy_pass = "sponsor-decoy-pin-11";
        let _w = create_wallet(layout, real_pass, false).unwrap();
        let wallet_path = active_wallet_path(layout);
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pass,
            Some(&decoy_words),
        )
        .unwrap();

        let decoy_pins = xcr_wallet::handles::decoy_handle_pins_path(&wallet_path);
        let _ = fs::remove_file(&decoy_pins);

        let target_owner = Address::from_bytes([0x66; 32]);
        let target_stealth = xcr_sdk::stealth_keypair(&[0x67; 32])
            .meta_address()
            .to_uri();

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c9, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        layout.ensure_dirs().unwrap();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let stealth_bg = target_stealth.clone();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { .. } => NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "target".to_owned(),
                        owner: target_owner,
                        stealth_uri: stealth_bg.clone(),
                        owner_since_epoch: 12,
                    },
                    other => panic!("unexpected RPC in decoy sponsorship handle test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());
        let voucher =
            issue_fee_sponsorship_voucher(layout, &decoy_pin, "@target.xcr", "0.01", 3600)
                .expect("decoy sponsorship via @handle.xcr must succeed");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert!(voucher.starts_with(SPONSOR_VOUCHER_PREFIX));

        // Primary `.handlepins` MUST NOT be created or mutated, and ZERO `.decoy.*` forensic
        // files may exist beside `wallet_path`:
        let primary_pins =
            xcr_wallet::SidecarKind::HandlePins.path_for(&wallet_path, layout.network_profile());
        assert!(
            !primary_pins.exists(),
            "decoy sponsorship must never create primary .handlepins"
        );
        let wallet_dir = wallet_path.parent().unwrap();
        for entry in fs::read_dir(wallet_dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".decoy."),
                "decoy forensic tell leaked beside wallet: {name}"
            );
            assert!(
                !name.contains("handlepins"),
                "handlepins file leaked into wallet dir: {name}"
            );
        }

        // Verify the isolated decoy temp anchor actually recorded the TOFU pin (proving
        // `Some(pin_anchor)` was passed instead of `None` / global `default.wallet.handlepins`):
        let decoy_anchor =
            xcr_wallet::handles::handle_pins_anchor_for_role(&wallet_path, SlotRole::Decoy);
        let decoy_records = WalletSessionService::for_layout(layout)
            .run_legacy_cli(|| xcr_wallet::handles::load_handle_pins(&decoy_anchor))
            .expect("load isolated decoy handlepins");
        assert!(
            decoy_records.iter().any(|r| r.normalized_name == "target"),
            "expected isolated decoy handlepins to record @target.xcr: {decoy_records:?}"
        );
        let _ = fs::remove_file(&decoy_pins);
        let mut lock_os = decoy_pins.as_os_str().to_owned();
        lock_os.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock_os));
    }
}
