// SPDX-License-Identifier: AGPL-3.0-only
//! Real production wallet bridges for Wave 5 Console TUI Epoch-0 features:
//! - PQ ZK Shielded Pool (`shield`, `unshield`, private spend, viewing keys `FVK`/`IVK`,
//!   and Proof of Innocence `InnocentPayment`)
//! - On-Chain Safety Vault (`fetch_vault_state`, deposit, queue withdrawal, emergency cancel)
//! - Cancellable Sends (`send_cancellable_with_seed`, window parsing, fee sizing)
//! - Century Metal Plate (`RS(44,36)`) export
//! - Duress PIN (`XCRENC06` decoy slot) & Silent SOS guardian enrolment
//!
//! 100% `#![forbid(unsafe_code)]`, delegating directly to `xcr-wallet` and `xcr-sdk` with
//! zero stubs and strict `SlotRole::Decoy` sidecar isolation.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::{SlotRole, ZeroizingSeed};
use xcr_wallet::cancellable;
use xcr_wallet::duress_pin;
use xcr_wallet::silent_sos;
use xcr_wallet::vault;

use crate::ops::{DEFAULT_TX_FEE, format_exact_xcr};
use crate::passphrase::{ct_eq_secret_str, parse_pin};
use crate::profiles::active_wallet_path;
use crate::session_service::WalletSessionService;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_rpc_receipt(action: &str, resp: NodeRpcResponse) -> Result<String, String> {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        } => {
            let clean_msg = sanitize_terminal_text(&message);
            if clean_msg.is_empty() {
                Ok(format!("{action} accepted (id: {}).", contract_id.to_hex()))
            } else {
                Ok(format!(
                    "{action} accepted: {clean_msg} (id: {}).",
                    contract_id.to_hex()
                ))
            }
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => Err(format!(
            "{action} rejected: {}",
            sanitize_terminal_text(&message)
        )),
        NodeRpcResponse::Error(err) => {
            Err(format!("{action} failed: {}", sanitize_terminal_text(&err)))
        }
        other => Err(format!("{action}: unexpected node reply ({other:?})")),
    }
}

// ============================================================================
// 1. PQ ZK Shielded Pool (`[z]`)
// ============================================================================

/// Live summary of the active wallet's PQ ZK Shielded Pool state and viewing keys.
///
/// Redacts `ivk_uri` and `fvk_uri` in [`std::fmt::Debug`] output and wipes both viewing-key
/// strings from memory on [`Drop`].
#[derive(Clone)]
pub struct ShieldedPoolOverview {
    pub shielded_address: String,
    pub shielded_bits: u128,
    pub note_count: usize,
    pub ivk_uri: String,
    pub fvk_uri: String,
    pub online: bool,
    pub status_note: String,
}

impl std::fmt::Debug for ShieldedPoolOverview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedPoolOverview")
            .field("shielded_address", &self.shielded_address)
            .field("shielded_bits", &self.shielded_bits)
            .field("note_count", &self.note_count)
            .field("ivk_uri", &"[REDACTED]")
            .field("fvk_uri", &"[REDACTED]")
            .field("online", &self.online)
            .field("status_note", &self.status_note)
            .finish()
    }
}

impl Drop for ShieldedPoolOverview {
    fn drop(&mut self) {
        let mut ivk = std::mem::take(&mut self.ivk_uri).into_bytes();
        ivk.resize(ivk.capacity(), 0);
        xcr_crypto::zeroize_bytes(&mut ivk);
        let mut fvk = std::mem::take(&mut self.fvk_uri).into_bytes();
        fvk.resize(fvk.capacity(), 0);
        xcr_crypto::zeroize_bytes(&mut fvk);
    }
}

/// Inspects the active wallet's PQ ZK Shielded Pool address, viewing keys (`FVK`/`IVK`),
/// and live unspent shielded balance (gracefully reporting offline status if local node is down).
pub fn shielded_pool_overview_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> ShieldedPoolOverview {
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let engine = session.pool_engine();
    let shielded_address = engine.shielded_address_uri();
    let ivk_uri = engine.ivk_uri();
    let fvk_uri = engine.fvk_uri();

    match xcr_console_node::local_rpc(layout) {
        Ok(node_addr) => match engine.scan(node_addr) {
            Ok(view) => {
                let shielded_bits = view.unspent_value();
                let note_count = view
                    .notes
                    .iter()
                    .filter(|(_, _, spent)| *spent == Some(false))
                    .count();
                ShieldedPoolOverview {
                    shielded_address,
                    shielded_bits,
                    note_count,
                    ivk_uri,
                    fvk_uri,
                    online: true,
                    status_note: format!(
                        "Synced ({note_count} unspent shielded note{})",
                        if note_count == 1 { "" } else { "s" }
                    ),
                }
            }
            Err(err) => ShieldedPoolOverview {
                shielded_address,
                shielded_bits: 0,
                note_count: 0,
                ivk_uri,
                fvk_uri,
                online: false,
                status_note: format!(
                    "Pool scan unavailable: {}",
                    sanitize_terminal_text(&err.to_string())
                ),
            },
        },
        Err(err) => ShieldedPoolOverview {
            shielded_address,
            shielded_bits: 0,
            note_count: 0,
            ivk_uri,
            fvk_uri,
            online: false,
            status_note: sanitize_terminal_text(&err),
        },
    }
}

/// Shields (deposits) `amount_str` XCR from the active transparent Account into the PQ ZK Shielded Pool.
pub fn shield_to_pool_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    amount_str: &str,
) -> Result<String, String> {
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount (e.g. 5.00).".to_owned())?;
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let resp = session
        .pool_engine()
        .shield(amt, DEFAULT_TX_FEE, node_addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(&format!("Shield {}", format_exact_xcr(amt)), resp)
}

/// Unshields `amount_str` XCR from the PQ ZK Shielded Pool to `dest_opt` (or own Account when blank).
pub fn unshield_from_pool_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    dest_opt: Option<&str>,
    amount_str: &str,
) -> Result<String, String> {
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount (e.g. 5.00).".to_owned())?;
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let engine = session.pool_engine();
    let dest_addr = match dest_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None => engine.active_account().address,
        Some(raw) => xcr_sdk::parse_payable_address(raw).ok_or_else(|| {
            "Destination must be a valid public `address:...` (or blank for self).".to_owned()
        })?,
    };
    let resp = engine
        .unshield(dest_addr, amt, DEFAULT_TX_FEE, node_addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(&format!("Unshield {}", format_exact_xcr(amt)), resp)
}

/// Sends `amount_str` XCR privately inside the PQ ZK Shielded Pool (`address/shielded:...`).
pub fn shielded_private_spend_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    to_uri: &str,
    amount_str: &str,
    memo: &str,
) -> Result<String, String> {
    let to_clean = to_uri.trim();
    if !to_clean.starts_with("address/shielded:") {
        return Err(
            "Private shielded spend recipient must start with `address/shielded:`.".to_owned(),
        );
    }
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount (e.g. 2.50).".to_owned())?;
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let resp = session
        .pool_engine()
        .send(to_clean, amt, memo.trim(), DEFAULT_TX_FEE, node_addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(
        &format!("Private shielded send {}", format_exact_xcr(amt)),
        resp,
    )
}

/// Builds a Proof of Innocence (`InnocentPayment`) payload bound to the active chain against a
/// clean-deposit set (hex-encoded `CleanSet` bytes) and returns a summary + hex payload.
pub fn build_innocent_payment_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    to_uri: &str,
    amount_str: &str,
    memo: &str,
    clean_set_hex: &str,
) -> Result<String, String> {
    let to_clean = to_uri.trim();
    if !to_clean.starts_with("address/shielded:") {
        return Err("Recipient must be a `address/shielded:...` URI.".to_owned());
    }
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount.".to_owned())?;
    let clean_bytes = xcr_sdk::hex_decode(clean_set_hex.trim())
        .ok_or_else(|| "Clean-deposit set must be valid hex-encoded CleanSet bytes.".to_owned())?;
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let payment = session
        .pool_engine()
        .pay_innocent(
            to_clean,
            amt,
            memo.trim(),
            DEFAULT_TX_FEE,
            &clean_bytes,
            node_addr,
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    let encoded = xcr_sdk::hex_encode(&payment.to_bytes());
    Ok(format!(
        "Built Proof-of-Innocence payment ({} bytes hex). Deliver to recipient for clean-set verification:\n{}",
        encoded.len() / 2,
        encoded
    ))
}

// ============================================================================
// 2. On-Chain Safety Vault (`[v]`)
// ============================================================================

/// Pending time-locked withdrawal entry inside [`VaultOverview`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPendingEntry {
    pub id: u64,
    pub destination: String,
    pub amount_bits: u128,
    pub unlock_at_ms: u64,
}

/// Live on-chain Safety Vault snapshot for the active wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultOverview {
    pub balance_bits: u128,
    pub timelock_ms: u64,
    pub now_ms: u64,
    pub has_active_guardian: bool,
    pub daily_limit_line: String,
    pub pending_daily_limit_line: Option<String>,
    pub pending: Vec<VaultPendingEntry>,
    pub online: bool,
    pub status_note: String,
}

/// Fetches the live on-chain Safety Vault state for the active session wallet.
pub fn vault_overview_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> VaultOverview {
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = svc.wallet_path().to_path_buf();
    let session = svc.session_from_master_seed(master_seed, role);
    let owner = session.account_address();

    let now_secs = now_unix_secs();
    let dl_policy =
        xcr_wallet::daily_limit::load_daily_limit_policy_for_role(&wallet_path, role, now_secs)
            .unwrap_or_default();
    let daily_limit_line = xcr_wallet::daily_limit::format_daily_limit(dl_policy.active_limit);
    let pending_daily_limit_line = dl_policy.pending.map(|p| {
        let rem = p.activates_at_unix.saturating_sub(now_secs);
        format!(
            "Pending daily cap: {} in {} (cancel: `xcr-console daily-limit cancel`)",
            xcr_wallet::daily_limit::format_daily_limit(p.target_limit),
            xcr_wallet::daily_limit::format_cooldown_remaining(rem),
        )
    });

    match xcr_console_node::local_rpc(layout) {
        Ok(node_addr) => match vault::fetch_vault_state(node_addr, &owner) {
            Ok(info) => {
                let pending = info
                    .pending
                    .into_iter()
                    .map(|(id, dest, amount, unlock_at_ms)| VaultPendingEntry {
                        id,
                        destination: xcr_sdk::format_payable_address(&dest),
                        amount_bits: amount.bits(),
                        unlock_at_ms,
                    })
                    .collect();
                VaultOverview {
                    balance_bits: info.balance.bits(),
                    timelock_ms: info.timelock_ms,
                    now_ms: info.now_ms,
                    has_active_guardian: info.has_active_guardian,
                    daily_limit_line,
                    pending_daily_limit_line,
                    pending,
                    online: true,
                    status_note: "Live on-chain Safety Vault state synced.".to_owned(),
                }
            }
            Err(err) => VaultOverview {
                balance_bits: 0,
                timelock_ms: xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
                now_ms: 0,
                has_active_guardian: false,
                daily_limit_line,
                pending_daily_limit_line,
                pending: Vec::new(),
                online: false,
                status_note: sanitize_terminal_text(&err.to_string()),
            },
        },
        Err(err) => VaultOverview {
            balance_bits: 0,
            timelock_ms: xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            now_ms: 0,
            has_active_guardian: false,
            daily_limit_line,
            pending_daily_limit_line,
            pending: Vec::new(),
            online: false,
            status_note: sanitize_terminal_text(&err),
        },
    }
}

/// Deposits `amount_str` XCR into the active wallet's on-chain Safety Vault with `delay_hours`
/// cooling-off delay (defaults to 24h when `0`).
pub fn vault_deposit_with_session(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    amount_str: &str,
    delay_hours: u64,
) -> Result<String, String> {
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount (e.g. 50.00).".to_owned())?;
    let timelock_ms = if delay_hours == 0 {
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        delay_hours
            .checked_mul(3_600_000)
            .ok_or_else(|| "Delay hours overflowed.".to_owned())?
    };
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let mut acct = session.active_account();
    let resp = svc
        .run_legacy_cli(|| {
            vault::vault_deposit_with_keypair(
                acct.address,
                &mut acct.keypair,
                amt,
                timelock_ms,
                DEFAULT_TX_FEE,
                node_addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(
        &format!("Safety Vault deposit {}", format_exact_xcr(amt)),
        resp,
    )
}

/// Queues a time-locked withdrawal of `amount_str` XCR from the active wallet's Safety Vault
/// to `dest_opt` (or own Account when blank).
pub fn vault_queue_withdrawal_with_session(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    dest_opt: Option<&str>,
    amount_str: &str,
) -> Result<String, String> {
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount.".to_owned())?;
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let mut acct = session.active_account();
    let dest = match dest_opt.map(str::trim).filter(|s| !s.is_empty()) {
        None => acct.address,
        Some(raw) => xcr_sdk::parse_payable_address(raw).ok_or_else(|| {
            "Destination must be a valid public `address:...` (or blank for self).".to_owned()
        })?,
    };
    let resp = svc
        .run_legacy_cli(|| {
            vault::vault_queue_withdrawal_with_keypair(
                acct.address,
                &mut acct.keypair,
                dest,
                amt,
                DEFAULT_TX_FEE,
                node_addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(
        &format!("Safety Vault withdrawal queued ({})", format_exact_xcr(amt)),
        resp,
    )
}

/// Cancels pending Safety Vault withdrawal `withdrawal_id` immediately (zero network fee!).
pub fn vault_cancel_withdrawal_with_session(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    withdrawal_id: u64,
) -> Result<String, String> {
    if withdrawal_id == 0 {
        return Err("Withdrawal ID must be >= 1.".to_owned());
    }
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.session_from_master_seed(master_seed, role);
    let mut acct = session.active_account();
    let resp = svc
        .run_legacy_cli(|| {
            vault::vault_emergency_cancel_with_keypair(
                acct.address,
                &mut acct.keypair,
                withdrawal_id,
                None,
                node_addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    format_rpc_receipt(
        &format!("Safety Vault cancel withdrawal #{withdrawal_id}"),
        resp,
    )
}

// ============================================================================
// 3. Cancellable Send (Optional Cancel Window Inside Send Flow)
// ============================================================================

/// Parses a user-entered cancel window (`10m`, `1h`, `24h`, `90s`, or plain seconds).
///
/// # Examples
///
/// ```
/// use xcr_console_wallet::{format_cancel_window, parse_cancel_window};
///
/// assert_eq!(parse_cancel_window("10m"), Some(600));
/// assert_eq!(parse_cancel_window("1h"), Some(3600));
/// assert_eq!(format_cancel_window(600), "10 minutes");
/// ```
pub fn parse_cancel_window(text: &str) -> Option<u64> {
    cancellable::parse_window(text)
}

/// Formats a cancel window duration (e.g. `10 minutes`, `1 hour`, `24 hours`).
pub fn format_cancel_window(secs: u64) -> String {
    cancellable::window_label(secs)
}

/// Canonical weight-scaled fee in bits for a cancellable send.
pub fn cancellable_send_fee_bits() -> u128 {
    cancellable::fee().bits()
}

/// Signs and submits a cancellable send with `window_secs` reversal window.
pub fn send_cancellable_with_session(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    recipient_str: &str,
    amount_str: &str,
    window_secs: u64,
) -> Result<String, String> {
    let amt = xcr_sdk::parse_decimal_xcr(amount_str.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| "Enter a positive decimal XCR amount.".to_owned())?;
    let trimmed_recipient = recipient_str.trim();
    if trimmed_recipient.starts_with("address/private:") || trimmed_recipient.starts_with("xcrsid")
    {
        return Err(
            "A cancellable send needs the recipient's public address or @handle, not a private address: the network has to know who it settles to."
                .to_owned(),
        );
    }
    let node_addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let wallet_path = active_wallet_path(layout);
    // RC1-H2: Route handle resolution through the explicit role-scoped handle-pin anchor so
    // `SlotRole::Decoy` uses its isolated ephemeral temp anchor and NEVER touches primary
    // `<wallet>.handlepins` or global `default.wallet.handlepins`.
    let pin_anchor = xcr_wallet::handles::handle_pins_anchor_for_role(&wallet_path, role);
    let net_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), svc.network());
    let (signed, resp) = svc
        .run_legacy_cli(|| {
            let recipient = xcr_wallet::cli_resolve_account_address_for_wallet(
                Some(pin_anchor.as_path()),
                trimmed_recipient,
                node_addr,
            )?;
            cancellable::send_cancellable_with_seed(
                net_seed.as_bytes(),
                recipient,
                amt,
                window_secs,
                node_addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => Ok(format!(
            "Sent {} (cancellable for {}, send_id: {})",
            format_exact_xcr(amt),
            cancellable::window_label(window_secs),
            signed.send_id.to_hex(),
        )),
        other => format_rpc_receipt("Cancellable send", other),
    }
}

// ============================================================================
// 4. Century Metal Plate (`RS(44,36)`) Export
// ============================================================================

/// Zeroizing export of the language-neutral `GF(256)` Reed-Solomon `RS(44,36)` Century Metal Plate.
pub struct CenturyPlateExport {
    pub uri: String,
    pub plate: String,
}

impl Drop for CenturyPlateExport {
    fn drop(&mut self) {
        let mut u = std::mem::take(&mut self.uri).into_bytes();
        xcr_secrets::zeroize_vec(&mut u);
        let mut p = std::mem::take(&mut self.plate).into_bytes();
        xcr_secrets::zeroize_vec(&mut p);
    }
}

/// Derives the `RS(44,36)` Century Metal Plate grid and `xcrcentury1_...` URI from `master_seed`.
pub fn export_century_plate_with_seed(master_seed: &ZeroizingSeed) -> CenturyPlateExport {
    CenturyPlateExport {
        uri: xcr_sdk::encode_century_backup_uri(master_seed.as_bytes()),
        plate: xcr_sdk::format_century_backup_plate(master_seed.as_bytes()),
    }
}

// ============================================================================
// 5. Duress PIN (`XCRENC06` Decoy) & Silent SOS Guardian Setup
// ============================================================================

/// Zeroizing result of setting up an `XCRENC06` Duress PIN decoy slot.
pub struct DuressSetupResult {
    pub decoy_address: String,
    pub decoy_words: String,
}

impl Drop for DuressSetupResult {
    fn drop(&mut self) {
        let mut w = std::mem::take(&mut self.decoy_words).into_bytes();
        xcr_secrets::zeroize_vec(&mut w);
    }
}

/// Seals a fresh `XCRENC06` decoy slot under `duress_pin` in the active wallet file (verified
/// against `real_password`), returning the decoy wallet's address and 24 words once.
pub fn configure_duress_pin(
    layout: &Layout,
    real_password: &str,
    duress_pin: &str,
) -> Result<DuressSetupResult, String> {
    parse_pin(duress_pin)?;
    if ct_eq_secret_str(real_password, duress_pin) {
        return Err("Duress PIN must be different from your real wallet passphrase.".to_owned());
    }
    let path = active_wallet_path(layout);
    let mut decoy_raw = duress_pin::set_duress_pin(&path, real_password, duress_pin, None)?;
    let decoy_seed = ZeroizingSeed::new(decoy_raw);
    xcr_secrets::zeroize_bytes(&mut decoy_raw);
    let decoy_words = xcr_sdk::encode_mnemonic_24(decoy_seed.as_bytes());
    let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
        decoy_seed.as_bytes(),
        layout.network_profile(),
    );
    let decoy_addr = xcr_sdk::account_keypair(net_seed.as_bytes()).address();
    Ok(DuressSetupResult {
        decoy_address: xcr_sdk::format_payable_address(&decoy_addr),
        decoy_words,
    })
}

/// Clears the `XCRENC06` decoy slot in the active wallet file back to random cover bytes.
pub fn remove_duress_pin_for_active_wallet(
    layout: &Layout,
    real_password: &str,
) -> Result<(), String> {
    let path = active_wallet_path(layout);
    duress_pin::remove_duress_pin(&path, real_password)
}

/// Enrols a Silent SOS guardian for the active wallet's decoy vault (requires real passphrase +
/// duress PIN + guardian's `address/private:...` stealth URI), returning the sealed SOS pack code.
pub fn enrol_silent_sos_guardian(
    layout: &Layout,
    real_password: &str,
    duress_pin: &str,
    guardian_stealth_uri: &str,
    label: &str,
) -> Result<String, String> {
    let guardian_meta = xcr_crypto::StealthMetaAddress::from_uri(guardian_stealth_uri.trim())
        .ok_or_else(|| {
            "Guardian address must be a valid `address/private:...` stealth URI.".to_owned()
        })?;
    let clean_label = sanitize_terminal_text(label.trim());
    let label_final = if clean_label.is_empty() {
        "Guardian"
    } else {
        &clean_label
    };
    let path = active_wallet_path(layout);
    let svc = WalletSessionService::for_layout(layout);
    svc.run_legacy_cli(|| {
        let mut decoy_net_seed =
            silent_sos::decoy_seed_for_setup(&path, Some(real_password), duress_pin)?;
        let kit_path = silent_sos::sos_kit_path(&path);
        let res = silent_sos::enrol_guardian(
            &kit_path,
            &decoy_net_seed,
            &guardian_meta,
            label_final,
            "Credits Console",
            1,
            8,
            now_unix_secs(),
        );
        xcr_secrets::zeroize_bytes(&mut decoy_net_seed);
        res.map(|enrol| enrol.pack_code)
    })
}

/// Helper formatting `Amount::from_bits(bits)` via canonical `format_exact_xcr`.
pub fn format_bits_exact(bits: u128) -> String {
    format_exact_xcr(Amount::from_bits(bits))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    #[test]
    fn century_plate_export_and_duress_pin_round_trip_with_real_sdk_codecs() {
        let tmp = TempLayout::new("tui-features-plate-duress");
        let real_pass = "real-console-pass-1";
        let decoy_pin = "decoy-console-pin-9";
        let _w = crate::create_wallet(&tmp.layout, real_pass, false).unwrap();

        let pin = xcr_sdk::ZeroizingPassphrase::new(real_pass.to_owned());
        let (seed, role, _, _) = crate::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        // 1. Century Metal Plate export round-trips cleanly via dry-run verifier:
        let plate = export_century_plate_with_seed(&seed);
        assert!(plate.uri.starts_with("xcrcentury1_"));
        assert!(!plate.plate.is_empty());
        let verify = crate::verify_backup_dry_run(&tmp.layout, Some(&pin), &plate.uri).unwrap();
        assert_eq!(verify.matches_active, Some(true));

        // 2. Shielded pool overview returns real diversified address & FVK/IVK URIs even offline:
        let overview = shielded_pool_overview_with_seed(&tmp.layout, &seed, role);
        assert!(overview.shielded_address.starts_with("address/shielded:"));
        assert!(overview.ivk_uri.starts_with("xcrivk1_"));
        assert!(overview.fvk_uri.starts_with("xcrfvk1_"));

        // 3. Duress PIN seals real XCRENC06 two-slot keystore and decoy unlocks cleanly:
        let setup = configure_duress_pin(&tmp.layout, real_pass, decoy_pin).unwrap();
        assert!(setup.decoy_address.starts_with("address:"));
        assert_eq!(setup.decoy_words.split_whitespace().count(), 24);

        let decoy_pw = xcr_sdk::ZeroizingPassphrase::new(decoy_pin.to_owned());
        let (_, decoy_role, _, _) = crate::unlock_active_wallet(&tmp.layout, &decoy_pw).unwrap();
        assert!(decoy_role.is_decoy());

        // 4. Silent SOS guardian enrolment produces a real sealed pack code:
        let guardian_seed = xcr_sdk::new_master_seed();
        let guardian_meta = xcr_crypto::StealthKeypair::from_seed(&guardian_seed).meta_address();
        let pack = enrol_silent_sos_guardian(
            &tmp.layout,
            real_pass,
            decoy_pin,
            &guardian_meta.to_uri(),
            "Alice",
        )
        .unwrap();
        assert!(!pack.is_empty());

        // 5. Removing duress PIN clears decoy slot so decoy PIN no longer opens it:
        remove_duress_pin_for_active_wallet(&tmp.layout, real_pass).unwrap();
        assert!(crate::unlock_active_wallet(&tmp.layout, &decoy_pw).is_err());

        // 6. Cancellable window parsing & fee sizing delegate to xcr_wallet::cancellable:
        assert_eq!(parse_cancel_window("10m"), Some(600));
        assert_eq!(parse_cancel_window("1h"), Some(3600));
        assert_eq!(parse_cancel_window("24h"), Some(86400));
        assert!(cancellable_send_fee_bits() > 0);
    }

    #[test]
    fn rc1_h2_decoy_cancellable_send_handle_lookup_uses_isolated_anchor_only() {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};
        use xcr_primitives::{Address, Hash32};

        let tmp = TempLayout::new("tui-rc1-h2-decoy-cancellable");
        let layout = &tmp.layout;
        let real_pass = "cancel-real-pass-99";
        let decoy_pin = "cancel-decoy-pin-11";
        let _w = crate::create_wallet(layout, real_pass, false).unwrap();
        let _setup = configure_duress_pin(layout, real_pass, decoy_pin).unwrap();

        let decoy_pw = xcr_sdk::ZeroizingPassphrase::new(decoy_pin.to_owned());
        let (decoy_seed, decoy_role, _, _) =
            crate::unlock_active_wallet(layout, &decoy_pw).unwrap();
        assert!(decoy_role.is_decoy());

        // Private stealth addresses must still be rejected cleanly:
        let priv_err = send_cancellable_with_session(
            layout,
            &decoy_seed,
            decoy_role,
            "address/private:abcd",
            "1.0",
            600,
        )
        .expect_err("private address must be rejected for cancellable send");
        assert!(
            priv_err.contains("public address or @handle"),
            "err={priv_err}"
        );

        let wallet_path = active_wallet_path(layout);
        let decoy_pins = xcr_wallet::handles::decoy_handle_pins_path(&wallet_path);
        let _ = fs::remove_file(&decoy_pins);

        let carol_owner = Address::from_bytes([0x77; 32]);
        let carol_stealth = xcr_sdk::stealth_keypair(&[0x78; 32])
            .meta_address()
            .to_uri();

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6ca, Duration::from_millis(25)).unwrap();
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
        let stealth_bg = carol_stealth.clone();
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
                        normalized_name: "carol".to_owned(),
                        owner: carol_owner,
                        stealth_uri: stealth_bg.clone(),
                        owner_since_epoch: 19,
                    },
                    NodeRpcRequest::CreateCancellableSend {
                        send_id,
                        recipient,
                        amount,
                        ..
                    } => {
                        assert_eq!(recipient, carol_owner);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: send_id,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "accepted".to_owned(),
                        }
                    }
                    other => panic!("unexpected RPC in decoy cancellable test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let msg = send_cancellable_with_session(
            layout,
            &decoy_seed,
            decoy_role,
            "@carol.xcr",
            "1.0",
            600,
        )
        .expect("decoy cancellable send via @carol.xcr must succeed");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert!(msg.contains("cancellable for 10 minutes"), "msg={msg}");

        // Primary `.handlepins` MUST NOT exist, and ZERO `.decoy.*` / `handlepins` files may be
        // written beside `wallet_path`:
        let primary_pins =
            xcr_wallet::SidecarKind::HandlePins.path_for(&wallet_path, layout.network_profile());
        assert!(
            !primary_pins.exists(),
            "decoy cancellable send must never create primary .handlepins"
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

        // Verify the isolated decoy temp anchor recorded `@carol.xcr`:
        let decoy_anchor =
            xcr_wallet::handles::handle_pins_anchor_for_role(&wallet_path, SlotRole::Decoy);
        let decoy_records = WalletSessionService::for_layout(layout)
            .run_legacy_cli(|| xcr_wallet::handles::load_handle_pins(&decoy_anchor))
            .expect("load isolated decoy handlepins");
        assert!(
            decoy_records.iter().any(|r| r.normalized_name == "carol"),
            "expected isolated decoy handlepins to record @carol.xcr: {decoy_records:?}"
        );
        let _ = fs::remove_file(&decoy_pins);
        let mut lock_os = decoy_pins.as_os_str().to_owned();
        lock_os.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock_os));
    }

    #[test]
    fn shielded_pool_overview_debug_redacts_viewing_keys_and_drops_cleanly() {
        let ivk_secret = "xcrivk1_secret_incoming_viewing_key_material_9f8e7d6c";
        let fvk_secret = "xcrfvk1_secret_full_viewing_key_material_1a2b3c4d";
        let overview = ShieldedPoolOverview {
            shielded_address: "address/shielded:public_demo_addr".to_owned(),
            shielded_bits: 1_500_000_000_000,
            note_count: 2,
            ivk_uri: ivk_secret.to_owned(),
            fvk_uri: fvk_secret.to_owned(),
            online: true,
            status_note: "Synced (2 unspent shielded notes)".to_owned(),
        };
        let dbg = format!("{overview:?}");
        assert!(
            !dbg.contains(ivk_secret),
            "ShieldedPoolOverview Debug leaked ivk_uri: {dbg}"
        );
        assert!(
            !dbg.contains(fvk_secret),
            "ShieldedPoolOverview Debug leaked fvk_uri: {dbg}"
        );
        assert!(
            dbg.contains("ivk_uri: \"[REDACTED]\""),
            "expected redacted ivk_uri in Debug output: {dbg}"
        );
        assert!(
            dbg.contains("fvk_uri: \"[REDACTED]\""),
            "expected redacted fvk_uri in Debug output: {dbg}"
        );
        assert!(dbg.contains("address/shielded:public_demo_addr"));
        drop(overview);
    }
}
