// SPDX-License-Identifier: Apache-2.0
//! Sealed `wallet.xcr` / multi-profile creation, recovery, compact `xcrsid1_...` stealth short
//! codes, `@handle.xcr` auto-claim, stealth auto-sweep, `node.wallet` sweep, and RPC payment dispatch.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_crypto::{
    PublicKey, StealthKeypair, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2};
use xcr_sdk::{ZeroizingPassphrase, ZeroizingSeed};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_wallet::private_default::{PayChoice, PayRoute, PaySent};

use crate::activity::append_history_dedup;
use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};
use crate::profiles::{
    DEFAULT_PROFILE, active_profile_name, active_wallet_path, any_wallet_exists,
    claimed_handle_path, has_active_wallet, normalize_profile_slug, pending_handle_path,
    profile_wallet_path, promote_pending_handle, read_pending_handle_norm,
    read_wallet_handle_display, save_pending_handle, write_active_profile,
};
use crate::rpc_fast::rpc_call_bounded_patience;

/// Shown when a newly created wallet cannot immediately register its account because the node is offline.
pub const ACCOUNT_LATER: &str =
    "The account registers once the node is running. Start it from the Node tab.";

/// Shown when a wallet is created on Mainnet (no miner faucet grant; receiving XCR activates the account).
pub const MAINNET_ACCOUNT_NOTE: &str =
    "Your wallet is ready. Receiving XCR activates your account on Mainnet.";

const PAY_TO_OWNER_FILE: &str = "pay_to.owner";
const PAY_TO_HANDLE_FILE: &str = "pay_to";
const PAY_TO_POLICY_FILE: &str = "pay_to.policy";
const NODE_WALLET_FILE: &str = "node.wallet";
const LEGACY_MINER_WALLET_FILE: &str = "miner.wallet";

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
        xcr_sdk::wipe_vec(&mut words_bytes);
        let mut card_bytes = std::mem::take(&mut self.card).into_bytes();
        xcr_sdk::wipe_vec(&mut card_bytes);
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
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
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
    let mut sealed = match xcr_sdk::owner_only::read_owner_only_file(&tmp_path) {
        Ok(bytes) => {
            let _ = fs::remove_file(&tmp_path);
            bytes
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
    };
    let write_res = xcr_sdk::owner_only::write_owner_only_file(path, &sealed);
    xcr_sdk::wipe_vec(&mut sealed);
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
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    if (wallet_present(&path) || wallet_present(&watch_path)) && !replace {
        return Err(
            "A wallet already exists. It was left as it is. Restore is not required.".to_owned(),
        );
    }
    let mut seed = xcr_sdk::new_master_seed();
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    let save_res = save_wallet_seed_atomic(&path, &passphrase, &seed, replace);
    xcr_sdk::wipe_bytes(&mut seed);
    save_res?;
    if wallet_present(&watch_path) {
        let _ = fs::remove_file(&watch_path);
    }
    let wallet = xcr_wallet::WalletFile::with_passphrase(&path, passphrase);
    let (words, card) = xcr_wallet::cli_export_backup_words(&wallet).map_err(|_| {
        "The wallet was saved, but the 24 words could not be shown. Restore is not possible from this screen.".to_owned()
    })?;
    let note = register_note(layout, pin);
    let receive = receive_address(layout, &ZeroizingPassphrase::new(pin.to_owned()))?;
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
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }

    let watch_path = crate::watch_only::watch_sidecar_path(&path);
    let replacing_existing = wallet_present(&path) || wallet_present(&watch_path);
    if replacing_existing && !replace {
        return Err(format!(
            "A wallet already exists for profile '{slug}'. It was left as it is."
        ));
    }

    let seed = ZeroizingSeed::new(xcr_sdk::new_master_seed());
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    save_wallet_seed_atomic(&path, &passphrase, seed.as_bytes(), replace)?;
    if replacing_existing {
        if wallet_present(&watch_path) {
            let _ = fs::remove_file(&watch_path);
        }
        let _ = fs::remove_file(pending_handle_path(&path));
        let _ = fs::remove_file(claimed_handle_path(&path));
    }
    let wallet = xcr_wallet::WalletFile::with_passphrase(&path, passphrase);

    let (words, card) = xcr_wallet::cli_export_backup_words(&wallet).map_err(|_| {
        "The wallet was saved, but the 24 words could not be shown. Restore is not possible from this screen.".to_owned()
    })?;

    if slug != DEFAULT_PROFILE || normalized_handle.is_some() {
        write_active_profile(layout, &slug)?;
    }

    if let Some(ref norm) = normalized_handle {
        save_pending_handle(&path, norm)?;
        if !had_any_wallet && reward_target_unclaimed(layout) {
            let keys = ZeroizingSeed::new(xcr_sdk::network_seed(
                seed.as_bytes(),
                layout.network_profile(),
            ));
            let pk = xcr_sdk::account_keypair(keys.as_bytes()).public_key();
            let _ = write_pay_to_with_owner(layout, &slug, &pk);
        }
    }

    let note = register_note(layout, pin);
    let receive = receive_address(layout, &ZeroizingPassphrase::new(pin.to_owned()))?;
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
    xcr_sdk::wipe_bytes(&mut raw_seed);
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let path = active_wallet_path(layout);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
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
    receive_address(layout, &passphrase)
}

/// Derives the payable address, compact `xcrsid1_...` stealth short code, full stealth URI, and
/// any owned/pending `@handle.xcr`. Best-effort publishes the stealth short code to the local node
/// directory when the node is running; works 100% offline otherwise.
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
    let master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );
    let network = layout.network_profile();
    let keys = ZeroizingSeed::new(xcr_sdk::network_seed(master.as_bytes(), network));
    let account_addr = xcr_sdk::account_keypair(keys.as_bytes()).address();
    let address = xcr_crypto::format_payable_address(&account_addr);
    let meta = xcr_sdk::stealth_keypair(keys.as_bytes()).meta_address();
    let short_code = Some(meta.short_code());
    let stealth = Some(meta.to_uri());

    if let Ok(addr) = xcr_console_node::local_rpc(layout) {
        let _ = with_network_lock(network, || {
            xcr_wallet::cli_publish_stealth_address_with_seed(keys.as_bytes(), addr)
        });
        if let Some(pending) = read_pending_handle_norm(wallet.path())
            && let Ok(NodeRpcResponse::HandleResolution {
                found: true, owner, ..
            }) = with_network_lock(network, || {
                xcr_wallet::cli_resolve_onchain_handle(&pending, addr)
            })
            && owner == account_addr
        {
            let _ = promote_pending_handle(wallet.path(), &pending);
        }
    }

    let handle = read_wallet_handle_display(wallet.path());
    Ok(ReceiveInfo {
        address,
        stealth,
        short_code,
        handle,
    })
}

/// Returns `(formatted_payable_address, Address)` from one single Argon2id unlock of the active wallet.
pub fn account_identity(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, Address), String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        let desc = crate::watch_only::load_active_watch_descriptor(layout)?;
        return Ok((
            xcr_crypto::format_payable_address(&desc.account_address),
            desc.account_address,
        ));
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    let master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );
    let keys = ZeroizingSeed::new(xcr_sdk::network_seed(
        master.as_bytes(),
        layout.network_profile(),
    ));
    let address = xcr_sdk::account_keypair(keys.as_bytes()).address();
    Ok((xcr_crypto::format_payable_address(&address), address))
}

/// Queries the account balance from the local node, automatically scans & submits claims for any
/// incoming `StealthUtxo`s belonging to this wallet, and auto-registers any pending `@handle.xcr`
/// once the wallet holds sufficient balance (`>= 0.10 XCR` + base fee).
pub fn balance_line(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    balance_line_inner(layout, pin, true)
}

/// Passive balance & incoming stealth scan used by background TUI polling: claims incoming
/// `StealthUtxo`s and promotes already-registered handles on-chain, without ever silently
/// spending XCR to submit a new `@handle.xcr` registration transaction.
pub fn balance_line_passive(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    balance_line_inner(layout, pin, false)
}

fn balance_line_inner(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    allow_handle_spend: bool,
) -> Result<String, String> {
    let addr = require_node_for_wallet(layout)?;
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return crate::watch_only::watch_only_balance_line(layout, addr);
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    let master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );
    let network = layout.network_profile();
    let keys = ZeroizingSeed::new(xcr_sdk::network_seed(master.as_bytes(), network));

    let (account_addr, mut response) =
        with_network_lock(network, || xcr_wallet::cli_get_balance(&wallet, addr))
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let (pending_stealth_bits, settled_stealth_bits, updated_balance) =
        scan_and_auto_claim_stealth(wallet.path(), network, keys.as_bytes(), addr);

    if let Some(new_bal) = updated_balance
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
            wallet.path(),
            network,
            keys.as_bytes(),
            account_addr,
            balance,
            addr,
            allow_handle_spend,
        );
    }

    Ok(format_balance_with_stealth(
        network,
        response,
        pending_stealth_bits,
        settled_stealth_bits,
    ))
}

/// Sends `amount` (a decimal XCR string) to `to`. `memo` may be empty.
///
/// Supports:
/// - Public `address:...` accounts (via zero-fee `cli_free_transfer` when shielded-pool deposits are
///   closed, e.g. Mainnet Day-1);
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
            let resp = with_network_lock(network, || {
                xcr_wallet::cli_free_transfer(&wallet, trimmed, amount, now_unix(), addr)
            })
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
            return match resp {
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    ..
                } => {
                    if let Ok(master) = xcr_wallet::load_master_seed(&wallet) {
                        let master = ZeroizingSeed::new(master);
                        let keys =
                            ZeroizingSeed::new(xcr_sdk::network_seed(master.as_bytes(), network));
                        append_history_dedup(
                            wallet.path(),
                            network,
                            keys.as_bytes(),
                            "sent",
                            amount,
                            &contract_id.to_hex(),
                            memo.trim(),
                        );
                    }
                    Ok(format!(
                        "Sent publicly ({}, 0.000000 XCR fee).",
                        amount.format_display()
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
                Amount::from_bits(500),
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
                Amount::from_bits(500),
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
            Amount::from_bits(500),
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
        let master = ZeroizingSeed::new(
            xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
        );
        let keys = ZeroizingSeed::new(xcr_sdk::network_seed(
            master.as_bytes(),
            layout.network_profile(),
        ));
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
    xcr_sdk::owner_only::write_owner_only_file(
        &node_dir.join(xcr_node::PAY_TO_FILE),
        &handle_bytes,
    )
    .map_err(|e| e.to_string())?;
    xcr_sdk::owner_only::write_owner_only_file(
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
                    _ => "0.000000 XCR".to_owned(),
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

/// Reads `<node_dir>/node.wallet` (`b"XCRSEED1"` + 32-byte seed), queries its `Account` balance on
/// `local_rpc(layout)`, and if `balance > MIN_BASE_FEE_BITS`, sweeps the full available balance
/// straight into the user's unlocked active wallet.
pub fn sweep_node_wallet(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    let wallet = open_wallet_for_layout(layout, pin)?;
    let user_master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );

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

    let mut raw = fs::read(&node_wallet_path).map_err(|e| e.to_string())?;
    if raw.len() != 40 || raw[..8] != xcr_wallet::WALLET_FILE_MAGIC {
        xcr_sdk::wipe_vec(&mut raw);
        return Err("node.wallet does not have a valid 40-byte XCRSEED1 header.".to_owned());
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&raw[8..40]);
    xcr_sdk::wipe_vec(&mut raw);
    let node_master = ZeroizingSeed::new(seed_arr);
    xcr_sdk::wipe_bytes(&mut seed_arr);

    let network = layout.network_profile();
    let node_net_seed = ZeroizingSeed::new(xcr_sdk::network_seed(node_master.as_bytes(), network));
    let user_net_seed = ZeroizingSeed::new(xcr_sdk::network_seed(user_master.as_bytes(), network));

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

    let (pending_bits, settled_bits, _) =
        scan_and_auto_claim_stealth(wallet.path(), network, user_net_seed.as_bytes(), addr);

    if settled_bits > 0 {
        Ok(format!(
            "Swept {} from node.wallet into your active wallet.",
            moved.format_display()
        ))
    } else if pending_bits > 0 {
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

fn register_note(layout: &Layout, pin: &str) -> String {
    if layout.network_profile() == NetworkProfile::Mainnet {
        return MAINNET_ACCOUNT_NOTE.to_owned();
    }
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    match xcr_console_node::local_rpc(layout) {
        Ok(addr) => {
            register_account(layout, &passphrase, addr).unwrap_or_else(|_| ACCOUNT_LATER.to_owned())
        }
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
    xcr_sdk::owner_only::write_owner_only_file(
        &node_dir.join(xcr_node::PAY_TO_FILE),
        &xcr_node::pay_to_bytes(pk),
    )
    .map_err(|e| e.to_string())?;
    let payable = xcr_crypto::format_payable_address(&pk.to_address());
    xcr_sdk::owner_only::write_owner_only_file(
        &node_dir.join(PAY_TO_OWNER_FILE),
        format!("{profile_slug}\t{payable}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(node_dir.join(PAY_TO_HANDLE_FILE));
    Ok(())
}

fn scan_and_auto_claim_stealth(
    wallet_path: &Path,
    network: NetworkProfile,
    keys: &[u8; 32],
    node_addr: SocketAddr,
) -> (u64, u64, Option<Amount>) {
    let outputs: Vec<StealthOutputRecordV2> =
        match xcr_p2p::fetch_all_stealth_outputs(node_addr, Duration::from_millis(2_500)) {
            Ok(list) => list,
            Err(_) => match rpc_call_bounded_patience(
                node_addr,
                &NodeRpcRequest::GetStealthOutputs,
                Duration::from_millis(1_500),
            ) {
                Ok(NodeRpcResponse::StealthOutputs { outputs }) => outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                    .collect(),
                _ => return (0, 0, None),
            },
        };

    if outputs.is_empty() {
        return (0, 0, None);
    }

    let stealth_kp = xcr_sdk::stealth_keypair(keys);
    let account_kp = xcr_sdk::account_keypair(keys);
    let account_addr = account_kp.address();
    let account_pk = account_kp.public_key();
    let spend_pub = stealth_kp.meta_address().spend_pub;
    let chain = network.chain_domain();

    let mut pending_bits = 0u64;
    let mut settled_bits = 0u64;
    let mut latest_balance = None;

    for (one_time_address, utxo_amt, ephemeral_pub, view_tag, enc_memo, kem_ct) in &outputs {
        let Some((mut stealth_tweak, dec_memo)) = match_stealth_record(
            &stealth_kp,
            one_time_address,
            ephemeral_pub,
            *view_tag,
            enc_memo,
            kem_ct,
        ) else {
            continue;
        };

        let sig64 = stealth_kp.sign_claim(&chain, one_time_address, &account_addr);
        let mut req = NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: *one_time_address,
            claimant_account: account_addr,
            claimant_pubkey: account_pk,
            spend_pub,
            stealth_tweak,
            claim_signature: sig64,
        };
        xcr_crypto::zeroize_bytes(&mut stealth_tweak);

        let reply = rpc_call_bounded_patience(node_addr, &req, Duration::from_millis(250));
        if let NodeRpcRequest::ClaimStealthUtxo {
            ref mut stealth_tweak,
            ..
        } = req
        {
            xcr_crypto::zeroize_bytes(stealth_tweak);
        }

        match reply {
            Ok(NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                new_account_balance,
                ..
            }) => {
                settled_bits = settled_bits.saturating_add(claimed_amount.bits());
                latest_balance = Some(new_account_balance);
                let kind = xcr_sdk::kind_for_private_payment(dec_memo.as_deref());
                append_history_dedup(
                    wallet_path,
                    network,
                    keys,
                    kind,
                    claimed_amount,
                    &one_time_address.short_hex(),
                    dec_memo.as_deref().unwrap_or(""),
                );
            }
            Ok(NodeRpcResponse::ContractPending { .. }) => {
                pending_bits = pending_bits.saturating_add(utxo_amt.bits());
                let kind = xcr_sdk::kind_for_private_payment(dec_memo.as_deref());
                append_history_dedup(
                    wallet_path,
                    network,
                    keys,
                    kind,
                    *utxo_amt,
                    &one_time_address.short_hex(),
                    dec_memo.as_deref().unwrap_or(""),
                );
            }
            _ => {}
        }
    }

    (pending_bits, settled_bits, latest_balance)
}

fn match_stealth_record(
    stealth_kp: &StealthKeypair,
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    enc_memo: &[u8],
    kem_ct: &[u8],
) -> Option<([u8; 32], Option<String>)> {
    let candidate = StealthOutput {
        ephemeral_pub: *ephemeral_pub,
        kem_ciphertext: kem_ct.to_vec(),
        view_tag,
        one_time_address: *one_time_address,
    };
    let (stealth_tweak, mut memo_key) = stealth_kp.scan_and_open_with_memo_key(&candidate)?;
    let dec_memo = open_stealth_memo(&memo_key, enc_memo)
        .or_else(|| open_legacy_stealth_memo_v1(&memo_key, enc_memo))
        .or_else(|| open_legacy_stealth_memo_v1(&stealth_tweak, enc_memo));
    xcr_crypto::zeroize_bytes(&mut memo_key);
    Some((stealth_tweak, dec_memo))
}

fn maybe_auto_claim_pending_handle(
    wallet_path: &Path,
    network: NetworkProfile,
    keys: &[u8; 32],
    account_addr: Address,
    balance: Amount,
    node_addr: SocketAddr,
    allow_handle_spend: bool,
) {
    let Some(pending_norm) = read_pending_handle_norm(wallet_path) else {
        return;
    };

    if let Ok(NodeRpcResponse::HandleResolution {
        found: true, owner, ..
    }) = with_network_lock(network, || {
        xcr_wallet::cli_resolve_onchain_handle(&pending_norm, node_addr)
    }) {
        if owner == account_addr {
            let _ = promote_pending_handle(wallet_path, &pending_norm);
        }
        return;
    }

    if !allow_handle_spend {
        return;
    }

    let min_reg_fee = xcr_sdk::registration_fee_for_handle(&pending_norm)
        .bits()
        .max(100_000);
    let required_bits = min_reg_fee.saturating_add(MIN_BASE_FEE_BITS);
    if balance.bits() < required_bits {
        return;
    }

    let stealth_uri = xcr_sdk::stealth_keypair(keys).meta_address().to_uri();
    let Ok((norm, owner, pk, fee, tx_id, signature_bytes)) =
        xcr_sdk::sign_handle_register(&network.chain_domain(), keys, &pending_norm, &stealth_uri)
    else {
        return;
    };
    let req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name: norm.clone(),
        actor: owner,
        actor_pubkey: pk,
        target_owner: owner,
        stealth_uri,
        fee,
        salt: [0u8; 16],
        signature_bytes,
    };

    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
        rpc_call_bounded_patience(node_addr, &req, Duration::from_millis(1_200))
    {
        let _ = promote_pending_handle(wallet_path, &norm);
    }
}

fn register_account(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    addr: SocketAddr,
) -> Result<String, String> {
    let network = layout.network_profile();
    if network == NetworkProfile::Mainnet {
        return Ok(MAINNET_ACCOUNT_NOTE.to_owned());
    }
    let wallet = open_wallet_for_layout(layout, pin)?;
    let master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );
    let keys = ZeroizingSeed::new(xcr_sdk::network_seed(master.as_bytes(), network));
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
    format!("{}.{:06} XCR", bits / 1_000_000, bits % 1_000_000)
}

fn format_balance_with_stealth(
    network: NetworkProfile,
    response: NodeRpcResponse,
    pending_stealth_bits: u64,
    settled_stealth_bits: u64,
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
                "Balance: 0.000000 XCR (account not yet active on-chain — receiving XCR activates it)."
                    .to_owned()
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
    use crate::activity::recent_activity_lines;
    use crate::backup_verify::verify_backup_dry_run;
    use crate::profiles::{list_wallet_profiles, switch_wallet_profile};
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
        let sealed = fs::read(layout.wallet_file()).unwrap();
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
        let before = fs::read(layout.wallet_file()).unwrap();
        let bad =
            restore_wallet(layout, "not a wallet phrase", "correct- battery9", true).unwrap_err();
        assert!(!bad.is_empty());
        assert_eq!(fs::read(layout.wallet_file()).unwrap(), before);
        assert!(restore_wallet(layout, &created.words, "135790", true).is_err());
        assert!(restore_wallet(layout, &created.words, "correct- battery9", false).is_err());
        assert_eq!(fs::read(layout.wallet_file()).unwrap(), before);

        let restored = restore_wallet(layout, &created.words, "second-passphrase9", true).unwrap();
        assert_eq!(restored.address, created.address);
        let resealed = fs::read(layout.wallet_file()).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(&resealed));
        assert_ne!(resealed, before);

        let chosen = pay_this_wallet(
            layout,
            &ZeroizingPassphrase::new("second-passphrase9".to_owned()),
        )
        .unwrap();
        assert!(chosen.contains("when it starts"));
        let pay = fs::read(layout.node_dir().join(xcr_node::PAY_TO_FILE)).unwrap();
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

        // Verify pending stealth claim formatting matches specification:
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
            "Balance: 10.000000 XCR (+ 5.000000 XCR stealth claimed — settles next epoch)"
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
        assert_eq!(
            fs::read_to_string(pending_handle_path(&active_wallet_path(layout)))
                .unwrap()
                .trim(),
            "bob"
        );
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
        assert_eq!(
            fs::read_to_string(layout.node_dir().join("pay_to"))
                .unwrap()
                .trim(),
            "@sam.xcr"
        );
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

        let bytes_before = fs::read(layout.wallet_file()).unwrap();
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
        assert_eq!(fs::read(layout.wallet_file()).unwrap(), bytes_before);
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
        let wallet_file =
            xcr_wallet::WalletFile::with_passphrase(layout.wallet_file(), pin.clone());
        let master = xcr_wallet::load_master_seed(&wallet_file).unwrap();
        let net_seed = xcr_sdk::network_seed(&master, layout.network_profile());
        let hostile_memo = "\x1b]52;c;cHduZWQ=\x07\x1b[31m\u{202e}Flat White\nReceipt";
        let hostile_ref = "\x1b[2Jtx_deadbeef1234";
        append_history_dedup(
            &layout.wallet_file(),
            layout.network_profile(),
            &net_seed,
            "received",
            Amount::from_credits(12).unwrap(),
            hostile_ref,
            hostile_memo,
        );
        // Duplicate `(kind, reference)` must not double-append:
        append_history_dedup(
            &layout.wallet_file(),
            layout.network_profile(),
            &net_seed,
            "received",
            Amount::from_credits(12).unwrap(),
            hostile_ref,
            hostile_memo,
        );

        let lines = recent_activity_lines(layout, &pin, 10).unwrap();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.contains("Received +12.000000 XCR"), "line={line}");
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

        // Corrupt `node.wallet` header rejected cleanly:
        fs::write(layout.node_dir().join("node.wallet"), b"BADMAGIC1234").unwrap();
        let corrupt = sweep_node_wallet(layout, &pin).unwrap_err();
        assert!(corrupt.contains("XCRSEED1"), "err={corrupt}");

        // Valid `XCRSEED1` `node.wallet`, but local node is offline -> `START_NODE`:
        let mut valid_node_wallet = Vec::with_capacity(40);
        valid_node_wallet.extend_from_slice(&xcr_wallet::WALLET_FILE_MAGIC);
        valid_node_wallet.extend_from_slice(&xcr_sdk::new_master_seed());
        fs::write(layout.node_dir().join("node.wallet"), &valid_node_wallet).unwrap();
        let offline = sweep_node_wallet(layout, &pin).unwrap_err();
        assert_eq!(offline, START_NODE);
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
                amount: Amount::from_bits(500),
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
