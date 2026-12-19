// SPDX-License-Identifier: Apache-2.0
//! Sealed `wallet.xcr` / multi-profile creation, recovery, compact `xcrsid1_...` stealth short
//! codes, `@handle.xcr` auto-claim, cursor-paginated stealth auto-sweep, `node.wallet` sweep,
//! duress `SlotRole::Decoy` isolation, and RPC payment dispatch.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{SlotRole, ZeroizingPassphrase, ZeroizingSeed};
use xcr_types::{Address, Amount, BITS_PER_CREDIT, MIN_BASE_FEE_BITS};
use xcr_wallet::private_default::{PayChoice, PayRoute, PaySent};

use crate::activity::append_history_dedup;
use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};
use crate::profiles::{
    DEFAULT_PROFILE, active_profile_name, active_wallet_path, any_wallet_exists,
    claimed_handle_path, has_active_wallet, normalize_profile_slug, pending_handle_path,
    profile_wallet_path, promote_pending_handle_for_role, read_pending_handle_norm_for_role,
    read_wallet_handle_display, read_wallet_handle_display_for_role, save_pending_handle,
    write_active_profile,
};
use crate::rpc_fast::rpc_call_bounded_patience;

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
const PAY_TO_POLICY_FILE: &str = "pay_to.policy";
const NODE_WALLET_FILE: &str = "node.wallet";
const LEGACY_MINER_WALLET_FILE: &str = "miner.wallet";

const STEALTH_CURSOR_MAGIC: [u8; 8] = *b"XCRSCUR1";
const STEALTH_CURSOR_BYTES: usize = 8 + 32 + 8;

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
    let write_res = xcr_secrets::write_owner_only_file(path, &sealed);
    xcr_secrets::zeroize_vec(&mut sealed);
    write_res.map_err(|e| e.to_string())
}

/// Payable address, compact `xcrsid1_...` stealth short code, full stealth URI, and `@handle.xcr`.
#[derive(Clone, Debug)]
pub struct ReceiveInfo {
    pub address: String,
    pub stealth: Option<String>,
    pub short_code: Option<String>,
    pub handle: Option<String>,
}

/// Saves a new wallet in the active profile path sealed with `pin`.
/// `replace` must be set to overwrite a file that is already there.
pub fn create_wallet(layout: &Layout, pin: &str, replace: bool) -> Result<NewWallet, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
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
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if wallet_present(&watch_path) {
        let _ = fs::remove_file(&watch_path);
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
        if wallet_present(&watch_path) {
            let _ = fs::remove_file(&watch_path);
        }
        let _ = fs::remove_file(pending_handle_path(&path));
        let _ = fs::remove_file(claimed_handle_path(&path));
    }

    let words = xcr_sdk::encode_mnemonic_24(seed.as_bytes());
    let card = xcr_sdk::format_backup_card_24(seed.as_bytes());

    if slug != DEFAULT_PROFILE || normalized_handle.is_some() {
        write_active_profile(layout, &slug)?;
    }

    if let Some(ref norm) = normalized_handle {
        save_pending_handle(&path, norm)?;
        if !had_any_wallet && reward_target_unclaimed(layout) {
            let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(
                seed.as_bytes(),
                layout.network_profile(),
            );
            let pk = xcr_sdk::account_keypair(keys.as_bytes()).public_key();
            let _ = write_pay_to_with_owner(layout, &slug, &pk);
        }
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
    let path = active_wallet_path(layout);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    if (wallet_present(&path) || wallet_present(&watch_path)) && !replace {
        return Err("A wallet already exists. It was left as it is.".to_owned());
    }
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if wallet_present(&watch_path) {
        let _ = fs::remove_file(&watch_path);
    }
    receive_address_with_seed(layout, &seed, SlotRole::Alone)
}

/// Unlocks the active full spending wallet ONCE via Argon2id
/// ([`xcr_wallet::load_master_seed_with_role_zeroizing`]), returning
/// `(master_seed, role, formatted_payable_address, account_address)` so interactive TUI sessions
/// can cache the unlocked seed in memory without re-running Argon2id on background ticks (`C3`).
pub fn unlock_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(ZeroizingSeed, SlotRole, String, Address), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    let keys =
        xcr_sdk::wallet_keys::network_seed_zeroizing(master.as_bytes(), layout.network_profile());
    let address = xcr_sdk::account_keypair(keys.as_bytes()).address();
    Ok((
        master,
        role,
        xcr_crypto::format_payable_address(&address),
        address,
    ))
}

/// Zero-Argon2id cached-session variant of [`receive_address`] (`C3` & `H3`).
///
/// Under a duress PIN (`role.is_decoy()`), never reads, exposes, or promotes the real wallet's
/// `.pending_handle` / `.claimed_handle` sidecars.
pub fn receive_address_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<ReceiveInfo, String> {
    let wallet_path = active_wallet_path(layout);
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let account_addr = xcr_sdk::account_keypair(keys.as_bytes()).address();
    let address = xcr_crypto::format_payable_address(&account_addr);
    let meta = xcr_sdk::stealth_keypair(keys.as_bytes()).meta_address();
    let short_code = Some(meta.short_code());
    let stealth = Some(meta.to_uri());

    if let Ok(addr) = xcr_console_node::local_rpc(layout) {
        let _ = with_network_lock(network, || {
            xcr_wallet::cli_publish_stealth_address_with_seed(keys.as_bytes(), addr)
        });
        if let Some(pending) = read_pending_handle_norm_for_role(&wallet_path, role)
            && let Ok(NodeRpcResponse::HandleResolution {
                found: true, owner, ..
            }) = with_network_lock(network, || {
                xcr_wallet::cli_resolve_onchain_handle(&pending, addr)
            })
            && owner == account_addr
        {
            let _ = promote_pending_handle_for_role(&wallet_path, &pending, role);
        }
    }

    let handle = read_wallet_handle_display_for_role(&wallet_path, role);
    Ok(ReceiveInfo {
        address,
        stealth,
        short_code,
        handle,
    })
}

/// Derives the payable address, compact `xcrsid1_...` stealth short code, full stealth URI, and
/// any owned/pending `@handle.xcr`. Best-effort publishes the stealth short code to the local node
/// directory when the node is running; works 100% offline otherwise.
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
            let _ = rpc_call_bounded_patience(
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
            stealth,
            short_code,
            handle,
        });
    }

    let wallet = open_wallet_for_layout(layout, pin)?;
    let (master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    receive_address_with_seed(layout, &master, role)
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
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    balance_line_with_seed_at(layout, &master, role, addr, allow_handle_spend)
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
    let wallet_path = active_wallet_path(layout);
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let account_addr = xcr_sdk::account_keypair(keys.as_bytes()).address();

    let mut response = xcr_p2p::rpc_call(
        addr,
        &NodeRpcRequest::GetAccount {
            address: account_addr,
        },
        Duration::from_secs(5),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let scan =
        scan_and_claim_stealth_for_wallet(&wallet_path, network, keys.as_bytes(), role, addr, None)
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
            keys.as_bytes(),
            role,
            account_addr,
            balance,
            addr,
            allow_handle_spend,
        );
    }

    Ok(format_balance_with_stealth(
        network,
        response,
        scan.pending_bits,
        scan.settled_bits,
    ))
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
/// - Public `address:...` accounts (via zero-fee `cli_free_transfer_with_seed` when shielded-pool
///   deposits are closed, e.g. Mainnet Day-1);
/// - Shielded-pool `address/shielded:...` destinations (via `private_default::cli_pay`);
/// - Compact `xcrsid1_...` stealth short codes, `@handle.xcr` handles, and `address/private:...`
///   stealth URIs (via 1-RTT 672-byte Bulletproof + ML-KEM-768 stealth payment).
pub fn send_payment(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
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
    let wallet = open_wallet_for_layout(layout, pin)?;
    let network = layout.network_profile();

    // 1. Public `address:...` routing when pool deposits are closed (Mainnet Day-1 / public mode).
    // Fail closed on RPC error so a transient node fault never silently downgrades privacy.
    if xcr_crypto::parse_payable_address(trimmed).is_some() {
        let pool_open = with_network_lock(network, || {
            xcr_wallet::private_default::cli_pool_deposits_open(addr)
        })
        .map_err(|e| {
            format!(
                "Could not verify shielded-pool status with the local node (refusing public fallback): {}",
                sanitize_terminal_text(&e.to_string())
            )
        })?;
        if !pool_open {
            let (master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
                .map_err(|_| PIN_REFUSED.to_owned())?;
            let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master.as_bytes(), network);
            let resp = with_network_lock(network, || {
                xcr_wallet::cli_free_transfer_with_seed(
                    keys.as_bytes(),
                    trimmed,
                    amount,
                    now_unix(),
                    addr,
                )
            })
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
            return match resp {
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    ..
                } => {
                    append_history_dedup(
                        wallet.path(),
                        network,
                        keys.as_bytes(),
                        role,
                        "sent",
                        amount,
                        &contract_id.to_hex(),
                        memo.trim(),
                    );
                    Ok(format!(
                        "Sent publicly ({}, {} fee).",
                        amount.format_display(),
                        format_exact_xcr(Amount::ZERO)
                    ))
                }
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    message,
                    ..
                }
                | NodeRpcResponse::Error(message) => Ok(refusal(&message)),
                _ => Ok("The node answered, but the payment result was not a receipt.".to_owned()),
            };
        }
        // Pool deposits are open: delegate to `private_default::cli_pay` so `CLAIM-PRIV-01`
        // refuses silent public fallback with a clear explanation.
        let sent = with_network_lock(network, || {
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
        return Ok(describe_sent(&sent));
    }

    // 2. Shielded-pool (`address/shielded:...`) routing:
    if xcr_wallet::private_default::is_private_address(trimmed) {
        let sent = with_network_lock(network, || {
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
        return Ok(describe_sent(&sent));
    }

    // 3. Stealth short codes (`xcrsid1_...`), `@handle.xcr`, `address/private:...`, and `xcr:` URIs:
    let resp = with_network_lock(network, || {
        xcr_wallet::cli_send_bulletproof_payment_with_memo(
            &wallet,
            trimmed.as_bytes(),
            amount,
            DEFAULT_TX_FEE,
            memo,
            addr,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    Ok(match resp {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => "Sent privately.".to_owned(),
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => refusal(&message),
        _ => "The node answered, but the payment result was not a receipt.".to_owned(),
    })
}

/// Saves this wallet's public key (`pay_to.pub`) for the node to pay on next startup, refusing
/// silent reward hijacks if `pay_to` / `pay_to.owner` already locks rewards to another profile.
pub fn pay_this_wallet(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    pay_this_wallet_with_override(layout, pin, false)
}

/// Same as [`pay_this_wallet`], allowing explicit administrative reassignment when `force_owner` is `true`.
pub fn pay_this_wallet_with_override(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    force_owner: bool,
) -> Result<String, String> {
    let pk = if crate::watch_only::is_active_profile_watch_only(layout) {
        let desc = crate::watch_only::load_active_watch_descriptor(layout)?;
        if desc.account_pubkey.to_address() != desc.account_address {
            return Err(
                "Refused reward target: watch-only descriptor public key does not match account address."
                    .to_owned(),
            );
        }
        desc.account_pubkey
    } else {
        let wallet = open_wallet_for_layout(layout, pin)?;
        let (master, _role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
            .map_err(|_| PIN_REFUSED.to_owned())?;
        let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(
            master.as_bytes(),
            layout.network_profile(),
        );
        xcr_sdk::account_keypair(keys.as_bytes()).public_key()
    };
    let profile = active_profile_name(layout);

    if !force_owner {
        check_reward_hijack_guard(layout, &profile, &pk)?;
    }

    write_pay_to_with_owner(layout, &profile, &pk)?;
    if xcr_console_node::status_at(layout).running {
        Ok("This wallet is saved as the reward address. The running node was not changed. Stop it and start it again. Coins already in the node's own wallet stay there.".to_owned())
    } else {
        Ok("This wallet is saved as the reward address. The node pays it when it starts. Coins already in the node's own wallet stay there.".to_owned())
    }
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

    // Respect owner policy / lock if a local wallet profile already locked `pay_to`:
    let node_dir = layout.node_dir();
    if xcr_node::load_reward_policy_from_dir(&node_dir)
        .ok()
        .flatten()
        .is_some()
    {
        return Err(
            "Refused to change miner reward target: node/pay_to.policy is locked by owner signature."
                .to_owned(),
        );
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

    let handle_bytes = xcr_node::pay_to_handle_bytes(&norm)
        .unwrap_or_else(|| format!("{canonical}\n").into_bytes());
    xcr_secrets::write_owner_only_file(&node_dir.join(xcr_node::PAY_TO_FILE), &handle_bytes)
        .map_err(|e| e.to_string())?;
    xcr_secrets::write_owner_only_file(
        &node_dir.join(PAY_TO_HANDLE_FILE),
        format!("{canonical}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;

    let network = layout.network_profile();
    let rpc_target = xcr_console_node::local_rpc(layout).ok();
    if let Some(addr) = rpc_target {
        match with_network_lock(network, || {
            xcr_wallet::cli_resolve_onchain_handle(&canonical, addr)
        }) {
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
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (user_master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;

    let node_wallet_path = {
        let current = layout.node_dir().join(NODE_WALLET_FILE);
        let legacy = layout.node_dir().join(LEGACY_MINER_WALLET_FILE);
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
    if raw.len() != 40 || raw[..8] != xcr_wallet::WALLET_FILE_MAGIC {
        xcr_secrets::zeroize_vec(&mut raw);
        return Err("node.wallet does not have a valid 40-byte XCRSEED1 header.".to_owned());
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&raw[8..40]);
    xcr_secrets::zeroize_vec(&mut raw);
    let node_master = ZeroizingSeed::new(seed_arr);
    xcr_secrets::zeroize_bytes(&mut seed_arr);

    let network = layout.network_profile();
    let node_net_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(node_master.as_bytes(), network);
    let user_net_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(user_master.as_bytes(), network);

    if node_net_seed.as_bytes() == user_net_seed.as_bytes() {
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

    let moved = with_network_lock(network, || {
        xcr_wallet::cli_move_to_new_wallet_with_seeds(
            node_net_seed.as_bytes(),
            user_net_seed.as_bytes(),
            balance,
            addr,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let scan = scan_and_claim_stealth_for_wallet(
        wallet.path(),
        network,
        user_net_seed.as_bytes(),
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
    !node_dir.join(xcr_node::PAY_TO_FILE).exists()
        && !node_dir.join(PAY_TO_HANDLE_FILE).exists()
        && !node_dir.join(PAY_TO_POLICY_FILE).exists()
        && !node_dir.join(PAY_TO_OWNER_FILE).exists()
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

fn check_reward_hijack_guard(
    layout: &Layout,
    current_profile: &str,
    my_pk: &PublicKey,
) -> Result<(), String> {
    let node_dir = layout.node_dir();
    if let Ok(Some(signed_policy)) = xcr_node::load_reward_policy_from_dir(&node_dir)
        && signed_policy.owner_pubkey != *my_pk
    {
        let existing_addr =
            xcr_crypto::format_payable_address(&signed_policy.owner_pubkey.to_address());
        return Err(format!(
            "Refused to overwrite miner reward target: node/pay_to.policy is signed by a different owner ({existing_addr})."
        ));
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

    let pay_to_path = node_dir.join(xcr_node::PAY_TO_FILE);
    if let Ok(bytes) = fs::read(&pay_to_path)
        && let Some(existing_pk) = xcr_node::pay_to_pubkey(&bytes)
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
    xcr_secrets::write_owner_only_file(
        &node_dir.join(xcr_node::PAY_TO_FILE),
        &xcr_node::pay_to_bytes(pk),
    )
    .map_err(|e| e.to_string())?;
    let payable = xcr_crypto::format_payable_address(&pk.to_address());
    xcr_secrets::write_owner_only_file(
        &node_dir.join(PAY_TO_OWNER_FILE),
        format!("{profile_slug}\t{payable}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(node_dir.join(PAY_TO_HANDLE_FILE));
    Ok(())
}

type DecoyCursorMap = BTreeMap<(u8, Address, SocketAddr), u64>;

static DECOY_STEALTH_CURSORS: OnceLock<Mutex<DecoyCursorMap>> = OnceLock::new();

fn decoy_stealth_cursors() -> &'static Mutex<DecoyCursorMap> {
    DECOY_STEALTH_CURSORS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn network_tag(network: NetworkProfile) -> u8 {
    match network {
        NetworkProfile::Mainnet => 0,
        NetworkProfile::TestnetBeta => 1,
        NetworkProfile::LocalDevnet => 2,
    }
}

fn load_decoy_cursor(
    network: NetworkProfile,
    account_addr: &Address,
    node_addr: SocketAddr,
) -> u64 {
    let key = (network_tag(network), *account_addr, node_addr);
    decoy_stealth_cursors()
        .lock()
        .ok()
        .and_then(|m| m.get(&key).copied())
        .unwrap_or(0)
}

fn save_decoy_cursor(
    network: NetworkProfile,
    account_addr: &Address,
    node_addr: SocketAddr,
    next_seq: u64,
) {
    let key = (network_tag(network), *account_addr, node_addr);
    if let Ok(mut m) = decoy_stealth_cursors().lock() {
        if m.len() >= 1_024
            && !m.contains_key(&key)
            && let Some(first_key) = m.keys().next().cloned()
        {
            m.remove(&first_key);
        }
        m.insert(key, next_seq);
    }
}

fn load_stealth_cursor_for_role(
    wallet_path: &Path,
    network: NetworkProfile,
    account_addr: &Address,
    node_addr: SocketAddr,
    role: SlotRole,
) -> u64 {
    if role.is_decoy() {
        return load_decoy_cursor(network, account_addr, node_addr);
    }
    let path = xcr_wallet::sidecar_path_for_network(wallet_path, network, "stealthcursor");
    let Ok(bytes) = xcr_secrets::read_owner_only_file(&path) else {
        return 0;
    };
    if bytes.len() != STEALTH_CURSOR_BYTES || bytes[..8] != STEALTH_CURSOR_MAGIC {
        return 0;
    }
    if &bytes[8..40] != account_addr.as_bytes() {
        return 0;
    }
    u64::from_le_bytes(bytes[40..48].try_into().expect("8 bytes"))
}

fn save_stealth_cursor_for_role(
    wallet_path: &Path,
    network: NetworkProfile,
    account_addr: &Address,
    node_addr: SocketAddr,
    role: SlotRole,
    next_seq: u64,
) {
    if role.is_decoy() {
        save_decoy_cursor(network, account_addr, node_addr, next_seq);
        return;
    }
    let path = xcr_wallet::sidecar_path_for_network(wallet_path, network, "stealthcursor");
    let mut buf = [0u8; STEALTH_CURSOR_BYTES];
    buf[..8].copy_from_slice(&STEALTH_CURSOR_MAGIC);
    buf[8..40].copy_from_slice(account_addr.as_bytes());
    buf[40..48].copy_from_slice(&next_seq.to_le_bytes());
    let _ = xcr_secrets::write_owner_only_file(&path, &buf);
}

fn scan_and_claim_stealth_for_wallet(
    wallet_path: &Path,
    network: NetworkProfile,
    keys: &[u8; 32],
    role: SlotRole,
    node_addr: SocketAddr,
    explicit_from_seq: Option<u64>,
) -> Result<PassiveStealthScan, String> {
    let account_addr = xcr_sdk::account_keypair(keys).address();
    let start_seq = match explicit_from_seq {
        Some(seq) => seq,
        None => load_stealth_cursor_for_role(wallet_path, network, &account_addr, node_addr, role),
    };

    let (scanned, next_seq, matches) = with_network_lock(network, || {
        xcr_wallet::stealth::cli_scan_and_claim_stealth_v2_since(keys, node_addr, start_seq, true)
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let mut pending_bits = 0u128;
    let mut settled_bits = 0u128;
    let mut latest_balance = None;

    for (one_time_address, amt, was_claimed, new_bal, dec_memo) in matches {
        if was_claimed {
            settled_bits = settled_bits.saturating_add(amt.bits());
            latest_balance = Some(new_bal);
        } else {
            pending_bits = pending_bits.saturating_add(amt.bits());
        }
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
        );
    }

    if explicit_from_seq.is_none() && next_seq != start_seq {
        save_stealth_cursor_for_role(
            wallet_path,
            network,
            &account_addr,
            node_addr,
            role,
            next_seq,
        );
    }

    Ok(PassiveStealthScan {
        scanned,
        next_seq,
        pending_bits,
        settled_bits,
        updated_balance: latest_balance,
    })
}

pub(crate) fn build_handle_register_request(
    network: NetworkProfile,
    keys: &[u8; 32],
    pending_norm: &str,
) -> Result<(String, NodeRpcRequest), &'static str> {
    let stealth_uri = xcr_sdk::stealth_keypair(keys).meta_address().to_uri();
    // M5: Use a fresh 128-bit random salt on every handle registration so a previously released
    // `@handle.xcr` can be re-registered without hitting `tx_id` replay rejection.
    let salt = xcr_sdk::random_salt16("XCR.HANDLE.REGISTER.SALT.V1");
    let (norm, owner, pk, fee, tx_id, signature_bytes) =
        xcr_sdk::handles::sign_handle_register_with_salt(
            &network.chain_domain(),
            keys,
            pending_norm,
            &stealth_uri,
            salt,
        )?;
    let req = NodeRpcRequest::RegisterOrTransferHandle {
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
    };
    Ok((norm, req))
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
    }) = with_network_lock(network, || {
        xcr_wallet::cli_resolve_onchain_handle(&pending_norm, node_addr)
    }) {
        if owner == account_addr {
            let _ = promote_pending_handle_for_role(wallet_path, &pending_norm, role);
        }
        return;
    }

    if !allow_handle_spend {
        return;
    }

    let required_bits = xcr_sdk::registration_fee_for_handle(&pending_norm)
        .bits()
        .saturating_add(MIN_BASE_FEE_BITS);
    if balance.bits() < required_bits {
        return;
    }

    let Ok((norm, req)) = build_handle_register_request(network, keys, &pending_norm) else {
        return;
    };

    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
        rpc_call_bounded_patience(node_addr, &req, Duration::from_millis(1_200))
    {
        let _ = promote_pending_handle_for_role(wallet_path, &norm, role);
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
    let grant = Amount::from_credits(20).expect("20 XCR fits in Amount");
    let daily = xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT;
    let (address, public_key, signature) =
        xcr_sdk::sign_account_registration(&network.chain_domain(), keys.as_bytes(), daily, grant);
    let request = NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: daily,
        signature,
    };
    let response = rpc_call_bounded_patience(addr, &request, Duration::from_millis(1_500))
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

fn format_exact_xcr(amount: Amount) -> String {
    let bits = amount.bits();
    format!(
        "{}.{:012} XCR",
        bits / BITS_PER_CREDIT,
        bits % BITS_PER_CREDIT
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

fn describe_sent(sent: &PaySent) -> String {
    let mut line = match &sent.answer {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => "Sent privately.".to_owned(),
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

pub(crate) fn with_network_lock<T>(network: NetworkProfile, f: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    xcr_wallet::set_cli_network(network);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{recent_activity_lines, recent_activity_lines_with_seed};
    use crate::backup_verify::verify_backup_dry_run;
    use crate::profiles::{
        active_handle_badge, active_handle_badge_for_role, list_wallet_profiles,
        promote_pending_handle, switch_wallet_profile,
    };
    use xcr_console_node::{START_NODE, TempLayout, status_at};
    use xcr_types::Hash32;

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
        assert_eq!(created.note, ACCOUNT_LATER);
        assert!(layout.wallet_file().is_file());
        let sealed = xcr_secrets::read_owner_only_file(&layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&sealed));
        assert!(!sealed.windows(32).any(|w| w == created.words.as_bytes()));
        assert!(!layout.node_dir().join(xcr_node::PAY_TO_FILE).exists());
        let untouched = status_at(layout);
        assert!(untouched.reward_line.contains("node's own wallet"));
        assert!(!untouched.reward_line.contains(&created.address));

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
        let pay = xcr_secrets::read_owner_only_file(&layout.node_dir().join(xcr_node::PAY_TO_FILE))
            .unwrap();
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
                daily_limit: xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT,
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
                daily_limit: xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT,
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
        assert!(layout.node_dir().join(xcr_node::PAY_TO_FILE).is_file());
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
        );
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
        );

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
        );
        append_history_dedup(
            &wallet_path,
            layout.network_profile(),
            decoy_net.as_bytes(),
            decoy_role,
            "sent",
            Amount::from_credits(1).unwrap(),
            "tx_decoy_noop",
            "decoy memo",
        );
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
                        epoch: xcr_types::EpochId(1),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::GetNetworkTelemetry => NodeRpcResponse::NetworkTelemetry {
                        epoch: xcr_types::EpochId(1),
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
                        daily_limit: xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT,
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
                daily_limit: xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT,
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
}
