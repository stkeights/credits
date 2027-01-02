// SPDX-License-Identifier: AGPL-3.0-only
//! Watch-only & cold-treasury audit mode (`IFR-19`): canonical `xcrwatch1:` descriptor codec
//! delegated to [`xcr_sdk::watch_only`] (Boundary Audit P2.6), zero-seed `<wallet>.watch`
//! (`XCRWCH01`) profile sidecars, live `Account` + `StealthUtxo` treasury auditing with decrypted
//! `StealthViewKey` memos, and spreadsheet-safe CSV tax/audit export.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing the `xcrwatch1:` descriptor encoding/checksum or the `XCRWCH01` `.watch` sidecar
//! format breaks existing cold-treasury watch-only audit setups.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_crypto::custody_codecs::sidecars::{
    AccountBindingRecord, decode_account_binding, encode_account_binding,
};
use xcr_crypto::{PublicKey, SignatureScheme, StealthViewKey};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT};
use xcr_sdk::ZeroizingPassphrase;
use xcr_sdk::watch_only as sdk_watch;
use xcr_wallet::stealth::StealthScanOptions;

use crate::profiles::{
    active_profile_name, active_wallet_path, normalize_profile_slug, profile_wallet_path,
    read_claimed_handle_norm_for_role, read_pending_handle_norm_for_role,
    read_wallet_handle_display, write_active_profile,
};
use crate::session_service::WalletSessionService;

/// Canonical URI prefix for watch-only cold-treasury descriptors (`xcrwatch1:<hex>`).
pub const WATCH_ONLY_URI_PREFIX: &str = sdk_watch::WATCH_ONLY_URI_PREFIX;

/// Canonical wire version for `xcrwatch1:` descriptors.
pub const WATCH_ONLY_URI_VERSION: u8 = sdk_watch::WATCH_ONLY_URI_VERSION;

/// Domain-separation tag for the 4-byte `xcrwatch1:` integrity checksum.
pub const WATCH_ONLY_CHECKSUM_DOMAIN: &str = sdk_watch::WATCH_ONLY_CHECKSUM_TAG;

/// On-disk header magic for `<wallet_path>.watch` watch-only profile sidecars (delegated to
/// `xcr_contracts::watch_uri::WATCH_ONLY_FILE_MAGIC`, `BI-M01`).
pub const WATCH_ONLY_FILE_MAGIC: &str =
    match core::str::from_utf8(&xcr_contracts::watch_uri::WATCH_ONLY_FILE_MAGIC) {
        Ok(s) => s,
        Err(_) => unreachable!(),
    };

/// Maximum UTF-8 byte length of the optional handle hint inside an `xcrwatch1:` descriptor.
pub const MAX_WATCH_HANDLE_BYTES: usize = sdk_watch::MAX_WATCH_HANDLE_BYTES;

/// Decoded `xcrwatch1:` watch-only cold-treasury descriptor holding zero spending keys.
#[derive(Clone)]
pub struct WatchOnlyDescriptor {
    pub account_address: Address,
    pub account_pubkey: PublicKey,
    pub stealth_view_key: StealthViewKey,
    pub handle: Option<String>,
}

impl core::fmt::Debug for WatchOnlyDescriptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WatchOnlyDescriptor")
            .field("account_address", &self.account_address)
            .field("account_pubkey", &self.account_pubkey)
            .field(
                "stealth_short_code",
                &self.stealth_view_key.meta_address().short_code(),
            )
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl From<sdk_watch::WatchOnlyDescriptor> for WatchOnlyDescriptor {
    fn from(d: sdk_watch::WatchOnlyDescriptor) -> Self {
        Self {
            account_address: d.account_address,
            account_pubkey: d.account_pubkey,
            stealth_view_key: d.stealth_view_key,
            handle: d.handle_hint,
        }
    }
}

impl WatchOnlyDescriptor {
    /// Validates this descriptor and delegates canonical `xcrwatch1:<hex>` URI encoding to
    /// [`xcr_sdk::watch_only::WatchOnlyDescriptor::encode_uri`] (Boundary Audit P2.6, `MD-18`).
    ///
    /// For cross-wallet rotated accounts (`self.account_pubkey.to_address() != self.account_address`),
    /// encodes a canonical genesis-self-consistent `xcrwatch1:<hex>` base URI paired with an
    /// explicit `?account=address:<64-hex>` rotated account parameter so export/import round-trips
    /// cleanly without forging mismatched V1 payload bytes.
    pub fn to_uri(&self) -> Result<String, String> {
        if self.account_address == Address::default() {
            return Err("Watch-only descriptor account address cannot be all-zero.".to_owned());
        }
        let clean_handle = match self.handle.as_deref() {
            Some(raw) => {
                if raw.chars().any(is_unsafe_terminal_char) {
                    return Err(
                        "Watch-only descriptor handle cannot contain control or BiDi characters."
                            .to_owned(),
                    );
                }
                let trimmed = raw.trim().to_ascii_lowercase();
                if trimmed.len() > MAX_WATCH_HANDLE_BYTES {
                    return Err(format!(
                        "Watch-only descriptor handle exceeds {MAX_WATCH_HANDLE_BYTES} bytes."
                    ));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            None => None,
        };
        let genesis_addr = self.account_pubkey.to_address();
        let base_sdk = sdk_watch::WatchOnlyDescriptor {
            account_address: genesis_addr,
            account_pubkey: self.account_pubkey,
            stealth_view_key: self.stealth_view_key.clone(),
            handle_hint: clean_handle,
        };
        let base_uri = base_sdk.encode_uri();
        if genesis_addr == self.account_address {
            Ok(base_uri)
        } else {
            Ok(format!(
                "{base_uri}?account={}",
                xcr_crypto::format_payable_address(&self.account_address)
            ))
        }
    }

    /// Parses and validates a canonical `xcrwatch1:<hex>` watch-only descriptor URI (plus optional
    /// `?account=address:<64-hex>` for cross-wallet rotated accounts, `MD-18`) by delegating
    /// wire framing, constant-time checksum, version, public key, and `StealthViewKey` verification
    /// to [`xcr_sdk::watch_only::WatchOnlyDescriptor::decode_uri`] (Boundary Audit P2.6).
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let trimmed = uri.trim();
        let (base_uri, query_opt) = match trimmed.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (trimmed, None),
        };
        let sdk_desc =
            sdk_watch::WatchOnlyDescriptor::decode_uri(base_uri).map_err(str::to_owned)?;
        if let Some(ref handle) = sdk_desc.handle_hint
            && handle.chars().any(is_unsafe_terminal_char)
        {
            return Err(
                "Watch-only descriptor handle contains unsafe control or BiDi characters."
                    .to_owned(),
            );
        }
        let mut desc = Self::from(sdk_desc);
        if let Some(query) = query_opt {
            if query.chars().any(is_unsafe_terminal_char) {
                return Err(
                    "Watch-only descriptor query contains unsafe control or BiDi characters."
                        .to_owned(),
                );
            }
            let raw_account = query.strip_prefix("account=").ok_or_else(|| {
                "Unsupported watch-only descriptor query parameter (expected ?account=address:...)."
                    .to_owned()
            })?;
            if raw_account.contains('&') || raw_account.contains('?') || raw_account.contains('#') {
                return Err(
                    "Watch-only descriptor query must contain only a single account parameter."
                        .to_owned(),
                );
            }
            let rotated_addr = xcr_crypto::parse_payable_address(raw_account).ok_or_else(|| {
                "Invalid rotated account address in watch-only descriptor query.".to_owned()
            })?;
            if rotated_addr == Address::default() {
                return Err(
                    "Rotated account address in watch-only descriptor cannot be all-zero."
                        .to_owned(),
                );
            }
            desc.account_address = rotated_addr;
        }
        Ok(desc)
    }

    /// Formats the optional handle hint as canonical `@handle.xcr` (when valid) or sanitized text.
    pub fn display_handle(&self) -> Option<String> {
        let h = self.handle.as_deref()?;
        if let Some(norm) = xcr_sdk::normalize_xcr_handle(h) {
            Some(xcr_sdk::format_xcr_handle(&norm))
        } else {
            let clean = sanitize_terminal_text(h);
            (!clean.is_empty()).then_some(clean)
        }
    }
}

/// Returns `<wallet_path>.watch` (`wallet.xcr.watch` or `wallets/<profile>.wallet.watch`).
pub(crate) fn watch_sidecar_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_owned();
    os.push(".watch");
    PathBuf::from(os)
}

/// Companion `XCRABND1` sidecar (`<wallet_path>.watch.account`) storing the explicit persistent
/// `account_address` when a watch-only profile tracks a cross-wallet rotated account (`MD-18`).
pub(crate) fn watch_rotated_account_sidecar_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_owned();
    os.push(".watch.account");
    PathBuf::from(os)
}

/// Removes `<wallet_path>.watch` and any `<wallet_path>.watch.account` companion, ignoring ONLY
/// `io::ErrorKind::NotFound` (`MD-23`, `MD-18`).
pub(crate) fn remove_watch_sidecars(wallet_path: &Path) -> Result<(), String> {
    for p in [
        watch_sidecar_path(wallet_path),
        watch_rotated_account_sidecar_path(wallet_path),
    ] {
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

pub(crate) fn is_wallet_path_watch_only(wallet_path: &Path) -> bool {
    fs::symlink_metadata(wallet_path).is_err()
        && fs::symlink_metadata(watch_sidecar_path(wallet_path)).is_ok()
}

/// Returns `true` when `<active_wallet_path>` does not exist and `<active_wallet_path>.watch` exists.
pub fn is_active_profile_watch_only(layout: &Layout) -> bool {
    is_wallet_path_watch_only(&active_wallet_path(layout))
}

/// Returns `true` when `profile_name` resolves to a pure `.watch` profile with no `.wallet` seed file.
pub fn is_profile_watch_only(layout: &Layout, profile_name: &str) -> bool {
    normalize_profile_slug(profile_name)
        .ok()
        .is_some_and(|slug| is_wallet_path_watch_only(&profile_wallet_path(layout, &slug)))
}

/// Loads and validates `<wallet_path>.watch` via [`xcr_sdk::watch_only::WatchOnlyDescriptor::load_watch_file`]
/// (owner-only bounded file I/O, symlink refusal, `XCRWCH01` framing, checksum verification, and
/// buffer zeroization, `H7` & `P2.6`).
pub(crate) fn load_watch_descriptor(wallet_path: &Path) -> Result<WatchOnlyDescriptor, String> {
    let watch_path = watch_sidecar_path(wallet_path);
    let sdk_desc = sdk_watch::WatchOnlyDescriptor::load_watch_file(&watch_path)
        .map_err(|e| format!("Watch-only profile file (.watch) could not be loaded: {e}"))?;
    if let Some(ref handle) = sdk_desc.handle_hint
        && handle.chars().any(is_unsafe_terminal_char)
    {
        return Err(
            "Watch-only descriptor handle contains unsafe control or BiDi characters.".to_owned(),
        );
    }
    let mut desc = WatchOnlyDescriptor::from(sdk_desc);
    let rotated_path = watch_rotated_account_sidecar_path(wallet_path);
    match xcr_secrets::read_owner_only_file(&rotated_path) {
        Ok(raw) => {
            let rec = decode_account_binding(&raw).ok_or_else(|| {
                "Watch-only rotated account binding (.watch.account) is corrupt.".to_owned()
            })?;
            desc.account_address = rec.account_address;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Watch-only rotated account binding (.watch.account) could not be loaded: {e}"
            ));
        }
    }
    Ok(desc)
}

pub(crate) fn load_active_watch_descriptor(layout: &Layout) -> Result<WatchOnlyDescriptor, String> {
    let wallet_path = active_wallet_path(layout);
    if !is_wallet_path_watch_only(&wallet_path) {
        if fs::symlink_metadata(&wallet_path).is_ok() {
            return Err(
                "Active profile holds a full spending wallet, not a watch-only treasury profile."
                    .to_owned(),
            );
        }
        return Err(
            "No watch-only profile configured. Import one with `xcr-console import-watch-key`."
                .to_owned(),
        );
    }
    load_watch_descriptor(&wallet_path)
}

/// Unlocks the active full wallet seed in memory, derives `(account_address, account_pubkey)` and
/// `StealthViewKey` (matching `cli_stealth_address` & `receive_address` 100% bit-for-bit), reads
/// any active handle hint (omitted under duress `SlotRole::Decoy`, `H3`), zeroizes all seed
/// buffers (`H5`), and returns the canonical `xcrwatch1:...` descriptor.
pub fn export_active_watch_descriptor(layout: &Layout, passphrase: &str) -> Result<String, String> {
    if is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is already watch-only and holds no spending seed to unlock.".to_owned(),
        );
    }
    let pin = ZeroizingPassphrase::new(passphrase.to_owned());
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(&pin)?;
    let role = session.role();

    let handle = read_claimed_handle_norm_for_role(svc.wallet_path(), role)
        .or_else(|| read_pending_handle_norm_for_role(svc.wallet_path(), role));
    let active_acct = session.active_account();
    let active_addr = active_acct.address;

    let sdk_desc =
        sdk_watch::WatchOnlyDescriptor::from_master_seed(session.network_seed(), handle.as_deref());
    let genesis_addr = sdk_desc.account_address;
    let mut desc = WatchOnlyDescriptor::from(sdk_desc);
    // MD-18 / RC1-H1: For cross-wallet rotated accounts (`active_addr != genesis_addr`), bind
    // `desc.account_pubkey` to the session's active signing `PublicKey` (matching the on-chain
    // `KeyRecord.active_pubkey` across ML-DSA-65, ML-DSA-87, SLH-DSA, and SLH-DSA-256s), while
    // keeping unrotated and in-place genesis accounts (`active_addr == genesis_addr`) 100%
    // unchanged canonical `xcrwatch1:<hex>` with zero `?account=` suffix.
    if active_addr != genesis_addr {
        desc.account_address = active_addr;
        desc.account_pubkey = active_acct.public_key();
    }
    let uri = desc.to_uri()?;
    // Fail closed if the serialized descriptor would ever fail `from_uri` on import (`[MEDIUM-5]`).
    let roundtrip = WatchOnlyDescriptor::from_uri(&uri)?;
    if roundtrip.account_address != active_addr || roundtrip.account_pubkey != desc.account_pubkey {
        return Err(
            "Watch-only descriptor account binding failed round-trip verification.".to_owned(),
        );
    }
    Ok(uri)
}

/// Validates `descriptor_uri`, refuses to overwrite any existing full spending `.wallet` file for
/// `profile_name`, writes `<profile_wallet_path>.watch` (`XCRWCH01\n<xcrwatch1:...>\n`) with owner-only
/// `0600` permissions via [`xcr_sdk::watch_only::WatchOnlyDescriptor::save_watch_file`], switches
/// the active profile to `profile_name`, and returns a summary.
pub fn import_watch_only_profile(
    layout: &Layout,
    profile_name: &str,
    descriptor_uri: &str,
) -> Result<String, String> {
    let desc = WatchOnlyDescriptor::from_uri(descriptor_uri)?;
    let slug = normalize_profile_slug(profile_name)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;

    let wallet_path = profile_wallet_path(layout, &slug);
    if fs::symlink_metadata(&wallet_path).is_ok() {
        return Err(format!(
            "Refused to overwrite existing full spending wallet for profile '{slug}'. Choose a separate cold-treasury profile name."
        ));
    }
    if let Some(parent) = wallet_path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }

    let watch_path = watch_sidecar_path(&wallet_path);
    let genesis_addr = desc.account_pubkey.to_address();
    // RC1-H1: If importing a cross-wallet rotated account while a local node is reachable and
    // already holds an on-chain `KeyRecord` for `desc.account_address`, fail closed immediately
    // when the on-chain active public key disagrees with `desc.account_pubkey` (while still
    // permitting air-gapped offline import when no local node is running).
    if desc.account_address != genesis_addr
        && let Ok(node_addr) = xcr_console_node::local_rpc(layout)
        && let Ok(NodeRpcResponse::KeyRecordInfo {
            account,
            record: Some(rec),
        }) = WalletSessionService::rpc_call_bounded(
            node_addr,
            &NodeRpcRequest::GetKeyRecord {
                account: desc.account_address,
            },
            Duration::from_millis(1_200),
        )
        && account == desc.account_address
        && rec.active_pubkey != desc.account_pubkey
    {
        return Err(
            "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain (on-chain KeyRecord active public key does not match descriptor)."
                .to_owned(),
        );
    }
    let base_sdk = sdk_watch::WatchOnlyDescriptor {
        account_address: genesis_addr,
        account_pubkey: desc.account_pubkey,
        stealth_view_key: desc.stealth_view_key.clone(),
        handle_hint: desc.handle.clone(),
    };
    base_sdk
        .save_watch_file(&watch_path)
        .map_err(|e| e.to_string())?;
    let rotated_path = watch_rotated_account_sidecar_path(&wallet_path);
    if desc.account_address != genesis_addr {
        let scheme = match desc.account_pubkey.scheme {
            SignatureScheme::HybridSchnorr25519MlDsa65
            | SignatureScheme::HybridMlDsa87
            | SignatureScheme::SlhDsa
            | SignatureScheme::SlhDsa256s => desc.account_pubkey.scheme,
            _ => xcr_sdk::ACCOUNT_SCHEME,
        };
        let encoded = encode_account_binding(&AccountBindingRecord {
            account_address: desc.account_address,
            active_scheme: scheme,
            generation: 1,
        })
        .ok_or_else(|| "Failed to encode rotated watch-only account binding.".to_owned())?;
        xcr_secrets::write_owner_only_file(&rotated_path, &encoded).map_err(|e| e.to_string())?;
    } else {
        match fs::remove_file(&rotated_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }

    write_active_profile(layout, &slug)?;

    let meta = desc.stealth_view_key.meta_address();
    if let Ok(node_addr) = xcr_console_node::local_rpc(layout) {
        let _ = WalletSessionService::rpc_call_bounded(
            node_addr,
            &NodeRpcRequest::PublishStealthAddress {
                meta_bytes: meta.to_bytes(),
            },
            Duration::from_millis(1_200),
        );
    }

    let formatted_addr = xcr_crypto::format_payable_address(&desc.account_address);
    let short_code = meta.short_code();
    let summary = match desc.display_handle() {
        Some(handle) => format!(
            "Imported watch-only profile '{slug}' ({handle}) — Account: {formatted_addr} · Stealth ID: {short_code} (0 spending keys on disk)."
        ),
        None => format!(
            "Imported watch-only profile '{slug}' — Account: {formatted_addr} · Stealth ID: {short_code} (0 spending keys on disk)."
        ),
    };
    Ok(sanitize_terminal_text(&summary))
}

#[derive(Clone)]
struct WatchedStealthUtxo {
    one_time_address: Address,
    amount: Amount,
    decrypted_memo: Option<String>,
}

impl std::fmt::Debug for WatchedStealthUtxo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchedStealthUtxo")
            .field("one_time_address", &self.one_time_address)
            .field("amount", &self.amount)
            .field("decrypted_memo", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WatchedStealthUtxo {
    fn drop(&mut self) {
        if let Some(memo) = self.decrypted_memo.take() {
            let mut bytes = memo.into_bytes();
            bytes.resize(bytes.capacity(), 0);
            xcr_crypto::zeroize_bytes(&mut bytes);
        }
    }
}

struct TreasuryAuditSnapshot {
    profile: String,
    descriptor: WatchOnlyDescriptor,
    handle_display: Option<String>,
    account_found: bool,
    account_balance: Amount,
    stealth_balance: Amount,
    total_balance: Amount,
    account_balance_proved: bool,
    stealth_outputs_proved: bool,
    proved_total_balance: Amount,
    matched_outputs: Vec<WatchedStealthUtxo>,
}

/// Public cryptographic-proof breakdown returned by [`watch_only_audit_lines_with_options`]
/// (`18 H-04`), surfacing Squad C7's `WatchAuditReport` verification flags directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchOnlyProofSummary {
    pub account_balance: Amount,
    pub unspent_stealth_balance: Amount,
    pub total_balance: Amount,
    pub account_balance_proved: bool,
    pub stealth_outputs_proved: bool,
    pub proved_total_balance: Amount,
    pub matched_output_count: usize,
}

/// Accumulates watched `StealthUtxo` amounts and `account_balance` using checked `u128` arithmetic
/// (never narrowing to `u64`, `C1`), returning `(stealth_balance, total_balance)`.
pub(crate) fn sum_watched_balances(
    account_balance: Amount,
    stealth_amounts: impl IntoIterator<Item = Amount>,
) -> Result<(Amount, Amount), String> {
    let mut stealth_bits = 0u128;
    for amt in stealth_amounts {
        stealth_bits = stealth_bits
            .checked_add(amt.bits())
            .ok_or_else(|| "Watched stealth balance overflow.".to_owned())?;
    }
    let stealth_balance = Amount::from_bits(stealth_bits);
    let total_balance = account_balance
        .checked_add(stealth_balance)
        .ok_or_else(|| "Total watched treasury balance overflow.".to_owned())?;
    Ok((stealth_balance, total_balance))
}

fn collect_watch_only_snapshot_with_options(
    layout: &Layout,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> Result<TreasuryAuditSnapshot, String> {
    let wallet_path = active_wallet_path(layout);
    let descriptor = load_active_watch_descriptor(layout)?;
    let profile = active_profile_name(layout);
    let handle_display =
        read_wallet_handle_display(&wallet_path).or_else(|| descriptor.display_handle());
    let watch_path = watch_sidecar_path(&wallet_path);

    // S5-E3 / MD-18 / RC1-H1 / RC2-H1a / RC2-H1b: Delegate BOTH unrotated AND cross-wallet
    // rotated watch-only audits to `xcr_wallet::watch_only::cli_watch_audit_report_for_account_with_options`
    // so rotated profiles:
    //   1. authenticate live on-chain `GetKeyRecord(rotated_addr)` (`active_pubkey == descriptor.account_pubkey`),
    //   2. never query the unregistered dummy `descriptor.account_pubkey.to_address()` on remote nodes,
    //   3. bind `key_record_commitment`, `authenticated_root == status.state_root`, `balance <= circulating_supply`,
    //      Merkle inclusion proof, and monotonic `<watch>.rootpin` checks directly to `rotated_addr`,
    //   4. stream stealth outputs in O(1) RAM with exact Squad C7 proof-flag semantics.
    let base_addr = descriptor.account_pubkey.to_address();
    let rotated_account =
        (descriptor.account_address != base_addr).then_some(descriptor.account_address);
    let report = WalletSessionService::run_legacy_cli_for_network(layout.network_profile(), || {
        xcr_wallet::watch_only::cli_watch_audit_report_for_account_with_options(
            &watch_path,
            rotated_account,
            node_addr,
            options,
        )
    })
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let mut seen_addresses = BTreeSet::new();
    let mut matched_outputs = Vec::with_capacity(report.stealth_outputs.len());
    for mut receipt in report.stealth_outputs {
        xcr_secrets::zeroize_bytes(&mut receipt.stealth_tweak);
        if receipt.amount.is_zero() || !seen_addresses.insert(receipt.one_time_address) {
            continue;
        }
        let decrypted_memo = receipt
            .memo
            .as_deref()
            .map(sanitize_terminal_text)
            .filter(|m| !m.is_empty());
        matched_outputs.push(WatchedStealthUtxo {
            one_time_address: receipt.one_time_address,
            amount: receipt.amount,
            decrypted_memo,
        });
    }

    let account_found =
        rotated_account.is_some() || !report.account_balance.is_zero() || report.account_nonce > 0;
    let (stealth_balance, _) = sum_watched_balances(
        report.account_balance,
        matched_outputs.iter().map(|item| item.amount),
    )?;
    // Preserve Squad C7's exact security semantics (`16 H-01`, `18 H-04`):
    // - On remote non-loopback nodes, `report.account_balance_proved == true`,
    //   `report.stealth_outputs_proved == false`, and `report.total_balance == report.proved_total_balance`
    //   (never inflating the proved total with unproved remote stealth hints).
    // - On a trusted local loopback node, `report.total_balance == account + stealth`.
    let account_balance = report.account_balance;
    let account_balance_proved = report.account_balance_proved;
    let stealth_outputs_proved = report.stealth_outputs_proved;
    let proved_total_balance = report.proved_total_balance;
    let total_balance = report.total_balance;

    Ok(TreasuryAuditSnapshot {
        profile,
        descriptor,
        handle_display,
        account_found,
        account_balance,
        stealth_balance,
        total_balance,
        account_balance_proved,
        stealth_outputs_proved,
        proved_total_balance,
        matched_outputs,
    })
}

/// Runs a watch-only audit and returns the structured [`WatchOnlyProofSummary`] exposing
/// `account_balance_proved`, `stealth_outputs_proved`, and `proved_total_balance` (`18 H-04`).
pub fn watch_only_proof_summary_with_options(
    layout: &Layout,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> Result<WatchOnlyProofSummary, String> {
    let snap = collect_watch_only_snapshot_with_options(layout, node_addr, options)?;
    Ok(WatchOnlyProofSummary {
        account_balance: snap.account_balance,
        unspent_stealth_balance: snap.stealth_balance,
        total_balance: snap.total_balance,
        account_balance_proved: snap.account_balance_proved,
        stealth_outputs_proved: snap.stealth_outputs_proved,
        proved_total_balance: snap.proved_total_balance,
        matched_output_count: snap.matched_outputs.len(),
    })
}

pub(crate) fn watch_only_balance_line(
    layout: &Layout,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let snap = collect_watch_only_snapshot_with_options(
        layout,
        node_addr,
        &StealthScanOptions::default(),
    )?;
    Ok(format_watch_only_balance_line(&snap))
}

fn format_watch_only_balance_line(snap: &TreasuryAuditSnapshot) -> String {
    if snap.account_balance_proved && !snap.stealth_outputs_proved {
        format!(
            "[WATCH-ONLY] {} proved (Account: {} [Merkle-proved] + unproved Stealth hint: {})",
            format_exact_xcr(snap.proved_total_balance),
            format_exact_xcr(snap.account_balance),
            format_exact_xcr(snap.stealth_balance)
        )
    } else {
        format!(
            "[WATCH-ONLY] {} (Account: {} + Stealth: {})",
            format_exact_xcr(snap.total_balance),
            format_exact_xcr(snap.account_balance),
            format_exact_xcr(snap.stealth_balance)
        )
    }
}

/// Loads `<active_wallet_path>.watch`, queries live `Account` balance, streams compact stealth
/// headers (`GetStealthHeadersSince` -> `GetStealthAnnouncementsBySeq`, `[S5-E3]`, constant RAM,
/// zero 16.77M truncation), decrypts memos (passing all rendered memo strings through
/// [`sanitize_terminal_text`]), checks live unspent `StealthUtxo` amounts, and formats a crisp
/// cold-treasury audit report.
pub fn watch_only_audit_lines(
    layout: &Layout,
    node_addr: SocketAddr,
) -> Result<Vec<String>, String> {
    watch_only_audit_lines_with_options(layout, node_addr, &StealthScanOptions::default())
}

/// [`watch_only_audit_lines`] with explicit [`StealthScanOptions`] (birthday epoch, optional
/// view-tag / PQ view-tag filters, and compact header page size; `[S5-E3]`).
pub fn watch_only_audit_lines_with_options(
    layout: &Layout,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> Result<Vec<String>, String> {
    let snap = collect_watch_only_snapshot_with_options(layout, node_addr, options)?;
    let meta = snap.descriptor.stealth_view_key.meta_address();
    let payable_addr = xcr_crypto::format_payable_address(&snap.descriptor.account_address);
    let short_code = meta.short_code();

    let mut lines = Vec::new();
    let header = match &snap.handle_display {
        Some(h) => format!(
            "[WATCH-ONLY] Cold Treasury Audit — profile '{}' ({})",
            sanitize_terminal_text(&snap.profile),
            sanitize_terminal_text(h)
        ),
        None => format!(
            "[WATCH-ONLY] Cold Treasury Audit — profile '{}'",
            sanitize_terminal_text(&snap.profile)
        ),
    };
    lines.push(sanitize_terminal_text(&header));
    lines.push(sanitize_terminal_text(&format!(
        "Account:    {payable_addr}"
    )));
    lines.push(sanitize_terminal_text(&format!("Stealth ID: {short_code}")));

    let acct_note = if snap.account_found {
        format_exact_xcr(snap.account_balance)
    } else {
        format!(
            "{} (Account not yet registered on-chain)",
            format_exact_xcr(Amount::ZERO)
        )
    };
    let acct_proof_tag = if snap.account_balance_proved {
        "Merkle-proved"
    } else {
        "local node"
    };
    let stealth_proof_tag = if snap.stealth_outputs_proved {
        "proved"
    } else if snap.account_balance_proved {
        "unproved remote hint"
    } else {
        "local node"
    };
    lines.push(sanitize_terminal_text(&format!(
        "Account balance:  {acct_note} [{acct_proof_tag}]"
    )));
    lines.push(sanitize_terminal_text(&format!(
        "Stealth balance:  {} ({} unspent output(s), {stealth_proof_tag})",
        format_exact_xcr(snap.stealth_balance),
        snap.matched_outputs.len()
    )));
    lines.push(sanitize_terminal_text(&format!(
        "Proved balance:   {}",
        format_exact_xcr(snap.proved_total_balance)
    )));
    lines.push(sanitize_terminal_text(&format!(
        "Total treasury:   {}",
        format_exact_xcr(snap.total_balance)
    )));

    if snap.matched_outputs.is_empty() {
        lines.push("Incoming stealth outputs: none currently unspent.".to_owned());
    } else {
        lines.push(format!(
            "Incoming stealth outputs ({}):",
            snap.matched_outputs.len()
        ));
        for utxo in snap.matched_outputs.iter().rev().take(32) {
            let short_ref = sanitize_terminal_text(&utxo.one_time_address.short_hex());
            let entry_line = match &utxo.decrypted_memo {
                Some(memo) => {
                    let clean_memo = sanitize_terminal_text(memo);
                    format!(
                        "  +{}  utxo {}  memo: \"{}\"",
                        format_exact_xcr(utxo.amount),
                        short_ref,
                        clean_memo
                    )
                }
                None => format!("  +{}  utxo {}", format_exact_xcr(utxo.amount), short_ref),
            };
            lines.push(sanitize_terminal_text(&entry_line));
        }
    }

    Ok(lines)
}

/// Exports a spreadsheet-safe CSV treasury audit report from the active watch-only profile to
/// `out_csv`, returning the number of data rows written.
pub fn export_watch_only_tax_csv(
    layout: &Layout,
    out_csv: &Path,
    node_addr: SocketAddr,
) -> Result<usize, String> {
    export_watch_only_tax_csv_with_options(
        layout,
        out_csv,
        node_addr,
        &StealthScanOptions::default(),
    )
}

/// [`export_watch_only_tax_csv`] with explicit [`StealthScanOptions`] (`[S5-E3]`).
pub fn export_watch_only_tax_csv_with_options(
    layout: &Layout,
    out_csv: &Path,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> Result<usize, String> {
    let snap = collect_watch_only_snapshot_with_options(layout, node_addr, options)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let ts_utc = xcr_sdk::format_utc_minute(now_secs);
    let profile_clean = sanitize_terminal_text(&snap.profile);
    let handle_clean = snap
        .handle_display
        .as_deref()
        .map(sanitize_terminal_text)
        .unwrap_or_default();
    let payable_addr = xcr_crypto::format_payable_address(&snap.descriptor.account_address);
    let short_code = snap.descriptor.stealth_view_key.meta_address().short_code();

    let mut csv = String::from("timestamp_utc,profile,handle,category,reference,amount_xcr,memo\n");
    let mut rows = 0usize;

    let acct_memo = if snap.account_found {
        "live on-chain Account balance"
    } else {
        "unregistered Account (0 balance)"
    };
    append_csv_row(
        &mut csv,
        &[
            &ts_utc,
            &profile_clean,
            &handle_clean,
            "account_balance",
            &payable_addr,
            &format_decimal_12(snap.account_balance),
            acct_memo,
        ],
    );
    rows += 1;

    for utxo in &snap.matched_outputs {
        let utxo_ref = xcr_crypto::format_payable_address(&utxo.one_time_address);
        let clean_memo = utxo
            .decrypted_memo
            .as_deref()
            .map(sanitize_terminal_text)
            .unwrap_or_default();
        append_csv_row(
            &mut csv,
            &[
                &ts_utc,
                &profile_clean,
                &handle_clean,
                "stealth_utxo",
                &utxo_ref,
                &format_decimal_12(utxo.amount),
                &clean_memo,
            ],
        );
        rows += 1;
    }

    let summary_memo = format!(
        "proved={} (account_proved={}, stealth_proved={}); Account + {} unspent stealth output(s)",
        format_decimal_12(snap.proved_total_balance),
        snap.account_balance_proved,
        snap.stealth_outputs_proved,
        snap.matched_outputs.len()
    );
    append_csv_row(
        &mut csv,
        &[
            &ts_utc,
            &profile_clean,
            &handle_clean,
            "total_watched_treasury",
            &short_code,
            &format_decimal_12(snap.total_balance),
            &summary_memo,
        ],
    );
    rows += 1;

    if let Some(parent) = out_csv.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    xcr_secrets::write_owner_only_file(out_csv, csv.as_bytes()).map_err(|e| e.to_string())?;
    Ok(rows)
}

fn append_csv_row(out: &mut String, cols: &[&str]) {
    for (idx, col) in cols.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_csv_cell(col));
    }
    out.push('\n');
}

fn escape_csv_cell(raw: &str) -> String {
    let clean = sanitize_terminal_text(raw);
    let first = clean.chars().next();
    let formula = matches!(
        first,
        Some('=' | '+' | '-' | '@' | '\u{ff1d}' | '\u{ff0b}' | '\u{ff0d}' | '\u{ff20}')
    );
    let guarded = if formula || clean.starts_with(['\t', '\r', '\n']) {
        format!("'{clean}")
    } else {
        clean
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub(crate) fn format_exact_xcr(amount: Amount) -> String {
    format!("{} XCR", format_decimal_12(amount))
}

pub(crate) fn format_decimal_12(amount: Amount) -> String {
    let bits = amount.bits();
    format!("{}.{:012}", bits / BITS_PER_CREDIT, bits % BITS_PER_CREDIT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use xcr_console_node::TempLayout;
    use xcr_crypto::{derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo};
    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcResponse};
    use xcr_primitives::Hash32;
    use xcr_sdk::{hex_decode, hex_encode};

    use crate::ops::{balance_line, create_profile_wallet, receive_address, send_payment};
    use crate::profiles::{has_active_wallet, list_wallet_profiles, switch_wallet_profile};

    #[test]
    fn export_watch_descriptor_matches_wallet_stealth_meta_address_and_short_code_bit_for_bit() {
        assert_eq!(
            WATCH_ONLY_FILE_MAGIC.as_bytes(),
            &sdk_watch::WATCH_ONLY_FILE_MAGIC
        );
        let tmp = TempLayout::new("watch-export");
        let layout = &tmp.layout;

        let created =
            create_profile_wallet(layout, Some("@Treasury.XCR"), "cold-vault-pass-99", false)
                .expect("create full treasury wallet");
        let pin = ZeroizingPassphrase::new("cold-vault-pass-99".to_owned());

        // Wrong passphrase must fail closed:
        assert!(export_active_watch_descriptor(layout, "wrong-passphrase-00").is_err());

        let uri = export_active_watch_descriptor(layout, "cold-vault-pass-99")
            .expect("export xcrwatch1 descriptor");
        assert!(uri.starts_with(WATCH_ONLY_URI_PREFIX));

        // Verify 100% parity with `xcr_sdk::watch_only::WatchOnlyDescriptor::decode_uri`:
        let sdk_decoded =
            sdk_watch::WatchOnlyDescriptor::decode_uri(&uri).expect("sdk decode xcrwatch1 URI");
        let decoded = WatchOnlyDescriptor::from_uri(&uri).expect("parse exported xcrwatch1 URI");
        assert_eq!(decoded.account_address, sdk_decoded.account_address);
        assert_eq!(decoded.account_pubkey, sdk_decoded.account_pubkey);
        assert_eq!(
            xcr_crypto::format_payable_address(&decoded.account_address),
            created.address
        );
        assert_eq!(decoded.account_pubkey.to_address(), decoded.account_address);
        assert_eq!(decoded.display_handle().as_deref(), Some("@treasury.xcr"));

        // Compare `StealthViewKey::meta_address()` bit-for-bit against `cli_stealth_address` & `receive_address`:
        let wallet_file =
            xcr_wallet::WalletFile::with_passphrase(active_wallet_path(layout), pin.clone());
        let (cli_acct_addr, cli_stealth_uri) =
            WalletSessionService::run_legacy_cli_for_network(layout.network_profile(), || {
                xcr_wallet::cli_stealth_address(&wallet_file)
            })
            .expect("cli_stealth_address");

        let view_meta = decoded.stealth_view_key.meta_address();
        assert_eq!(decoded.account_address, cli_acct_addr);
        assert_eq!(view_meta.to_uri(), cli_stealth_uri);
        assert_eq!(Some(view_meta.to_uri()), created.stealth);
        assert_eq!(Some(view_meta.short_code()), created.short_code);

        let wallet_meta = xcr_crypto::StealthMetaAddress::from_uri(&cli_stealth_uri)
            .expect("parse wallet stealth URI");
        assert_eq!(view_meta.to_bytes(), wallet_meta.to_bytes());
        assert_eq!(decoded.to_uri().expect("roundtrip URI"), uri);
    }

    #[test]
    fn import_watch_only_profile_has_zero_seed_on_disk_scans_encrypted_memos_and_refuses_spend() {
        let src_tmp = TempLayout::new("watch-src");
        let watch_tmp = TempLayout::new("watch-dst");
        let src_layout = &src_tmp.layout;
        let watch_layout = &watch_tmp.layout;

        let created = create_profile_wallet(
            src_layout,
            Some("@coldvault.xcr"),
            "airgap-master-secret-1",
            false,
        )
        .expect("create air-gapped wallet");

        // Grab raw master seed & network seed strictly in test RAM so we can verify ZERO seed bytes
        // exist anywhere on `watch_layout`'s disk after importing `xcrwatch1:...`:
        let src_pin = ZeroizingPassphrase::new("airgap-master-secret-1".to_owned());
        let src_wallet =
            xcr_wallet::WalletFile::with_passphrase(active_wallet_path(src_layout), src_pin);
        let raw_master_seed =
            xcr_wallet::load_master_seed_zeroizing(&src_wallet).expect("master seed");
        let raw_network_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
            raw_master_seed.as_bytes(),
            src_layout.network_profile(),
        );

        let descriptor_uri =
            export_active_watch_descriptor(src_layout, "airgap-master-secret-1").expect("export");

        // Refuses to overwrite an existing full spending `.wallet` profile:
        let _existing =
            create_profile_wallet(watch_layout, Some("@hot.xcr"), "hot-wallet-pass-22", false)
                .expect("create hot profile");
        assert!(import_watch_only_profile(watch_layout, "hot", &descriptor_uri).is_err());

        // Import into fresh watch-only profile `coldvault`:
        let summary = import_watch_only_profile(watch_layout, "coldvault", &descriptor_uri)
            .expect("import watch-only profile");
        assert!(summary.contains(&created.address), "summary={summary}");
        assert!(
            summary.contains(created.short_code.as_deref().unwrap()),
            "summary={summary}"
        );
        assert!(summary.contains("@coldvault.xcr"), "summary={summary}");

        assert!(is_active_profile_watch_only(watch_layout));
        assert!(is_profile_watch_only(watch_layout, "coldvault"));
        assert!(!is_profile_watch_only(watch_layout, "hot"));
        assert!(has_active_wallet(watch_layout));
        assert_eq!(
            list_wallet_profiles(watch_layout),
            vec!["coldvault".to_owned(), "hot".to_owned()]
        );

        // Verify ZERO `.wallet` file exists for `coldvault`, and ZERO master/network seed bytes exist in `.wallet.watch`:
        let cold_wallet_path = active_wallet_path(watch_layout);
        assert!(!cold_wallet_path.exists(), "no spending .wallet may exist");
        let cold_watch_path = watch_sidecar_path(&cold_wallet_path);
        assert!(cold_watch_path.is_file(), ".wallet.watch must exist");
        assert!(xcr_secrets::is_owner_only(&cold_watch_path));
        let disk_bytes =
            xcr_secrets::read_owner_only_file(&cold_watch_path).expect("read .wallet.watch");
        assert!(!xcr_sdk::is_wallet_file_bytes(&disk_bytes));
        assert!(
            !disk_bytes
                .windows(32)
                .any(|w| w == raw_master_seed.as_bytes() || w == raw_network_seed.as_bytes()),
            "no master or network seed bytes may appear on disk"
        );
        let hex_master = hex_encode(raw_master_seed.as_bytes());
        let hex_net = hex_encode(raw_network_seed.as_bytes());
        let disk_str = String::from_utf8_lossy(&disk_bytes);
        assert!(!disk_str.contains(&hex_master));
        assert!(!disk_str.contains(&hex_net));

        // `receive_address` works with an empty passphrase on watch-only profile:
        let empty_pin = ZeroizingPassphrase::new(String::new());
        let recv = receive_address(watch_layout, &empty_pin).expect("watch-only receive_address");
        assert_eq!(recv.address, created.address);
        assert_eq!(recv.short_code, created.short_code);
        assert_eq!(recv.stealth, created.stealth);
        assert_eq!(recv.handle.as_deref(), Some("@coldvault.xcr"));

        // `send_payment` refuses to spend with the exact cold-treasury message:
        let spend_err = send_payment(watch_layout, &empty_pin, "address:00", "1.0", "")
            .expect_err("watch-only must refuse spending");
        assert_eq!(
            spend_err,
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
        );

        // Profile switching between `hot` and watch-only `coldvault` works seamlessly:
        switch_wallet_profile(watch_layout, "hot").expect("switch to hot");
        assert!(!is_active_profile_watch_only(watch_layout));
        switch_wallet_profile(watch_layout, "coldvault").expect("switch back to coldvault");
        assert!(is_active_profile_watch_only(watch_layout));

        // Spin up a lightweight local UDP `DatagramEndpoint` mock node to verify live V3
        // `StealthViewKey` scanning, encrypted memo decryption + terminal sanitization,
        // `balance_line` (`[WATCH-ONLY] ...`), `watch_only_audit_lines`, and 12-decimal CSV export!
        let loaded_desc = load_active_watch_descriptor(watch_layout).expect("load watch desc");
        let target_meta = loaded_desc.stealth_view_key.meta_address();
        let (stealth_out, _tweak, memo_key) =
            derive_stealth_output_with_memo_key(&target_meta, &[0x42; 32])
                .expect("derive stealth output");
        let hostile_memo = "\x1b]52;c;cHduZWQ=\x07\u{202e}Invoice #4092 =Paid";
        let encrypted_memo = seal_stealth_memo(&memo_key, hostile_memo);

        // Also add an unrelated stealth output for another wallet to verify view-tag filtering:
        let other_meta = xcr_crypto::StealthKeypair::from_seed(&[0x99; 32]).meta_address();
        let (other_out, _, other_mk) =
            derive_stealth_output_with_memo_key(&other_meta, &[0x77; 32]).unwrap();
        let other_enc_memo = seal_stealth_memo(&other_mk, "Not ours");

        let mut server = DatagramEndpoint::bind_loopback(0x77a7_c001, Duration::from_millis(25))
            .expect("bind mock UDP RPC node");
        let server_addr = server.local_addr();
        watch_layout.ensure_dirs().unwrap();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&watch_layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&watch_layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let watched_addr = loaded_desc.account_address;
        let expected_meta_id = target_meta.id();
        let published_stealth = Arc::new(AtomicBool::new(false));
        let published_bg = Arc::clone(&published_stealth);
        let stealth_amt = Amount::from_bits(25 * BITS_PER_CREDIT + BITS_PER_CREDIT / 2);

        let handle = std::thread::spawn(move || {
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
                let reply = match inner {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(7),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::GetNetworkTelemetry => NodeRpcResponse::NetworkTelemetry {
                        epoch: xcr_primitives::EpochId(7),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                        connected_peers: 4,
                        active_miners: 2,
                        peers_seen_24h: 4,
                    },
                    NodeRpcRequest::GetAccount { address } if address == watched_addr => {
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(100).unwrap(),
                            nonce: 3,
                            daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetStealthOutputsSince { from_seq, .. } => {
                        let mut all = [
                            (
                                other_out.one_time_address,
                                Amount::from_credits(999).unwrap(),
                                other_out.ephemeral_pub,
                                other_out.view_tag,
                                other_enc_memo.clone(),
                                other_out.kem_ciphertext.clone(),
                                other_out.janus_tag,
                                other_out.out_ciphertext.clone(),
                            ),
                            (
                                stealth_out.one_time_address,
                                stealth_amt,
                                stealth_out.ephemeral_pub,
                                stealth_out.view_tag,
                                encrypted_memo.clone(),
                                stealth_out.kem_ciphertext.clone(),
                                stealth_out.janus_tag,
                                stealth_out.out_ciphertext.clone(),
                            ),
                        ];
                        all.sort_by_key(|item| *item.0.as_bytes());
                        let start = (from_seq as usize).min(all.len());
                        NodeRpcResponse::StealthOutputsSince {
                            outputs: all[start..].to_vec(),
                            next_seq: all.len() as u64,
                            total_seq: all.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::PublishStealthAddress { .. } => {
                        published_bg.store(true, Ordering::Relaxed);
                        NodeRpcResponse::StealthAddressPublished {
                            id: expected_meta_id,
                        }
                    }
                    NodeRpcRequest::ClaimStealthUtxo { .. }
                    | NodeRpcRequest::ClaimStealthUtxoV3 { .. } => {
                        panic!("watch-only mode MUST NEVER attempt ClaimStealthUtxo!");
                    }
                    _ => NodeRpcResponse::Error("unexpected request".to_owned()),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &reply.encode());
            }
        });

        let recv_online =
            receive_address(watch_layout, &empty_pin).expect("online receive_address");
        assert_eq!(recv_online.short_code, created.short_code);
        assert!(
            published_stealth.load(Ordering::Relaxed),
            "receive_address should auto-publish PublishStealthAddress when node is online"
        );

        let bal = balance_line(watch_layout, &empty_pin).expect("watch-only balance_line");
        assert_eq!(
            bal,
            "[WATCH-ONLY] 125.500000000000 XCR (Account: 100.000000000000 XCR + Stealth: 25.500000000000 XCR)"
        );

        let proof_summary = watch_only_proof_summary_with_options(
            watch_layout,
            server_addr,
            &StealthScanOptions::default(),
        )
        .expect("watch_only_proof_summary");
        // Local loopback node does not run remote Merkle light proofs (`account_balance_proved == false`),
        // while still reporting the full local `total_balance` (`16 H-01`, `18 H-04`).
        assert!(!proof_summary.account_balance_proved);
        assert!(!proof_summary.stealth_outputs_proved);
        assert_eq!(proof_summary.proved_total_balance, Amount::ZERO);
        assert_eq!(
            proof_summary.total_balance,
            Amount::from_bits(125 * BITS_PER_CREDIT + BITS_PER_CREDIT / 2)
        );

        // Verify formatting clearly distinguishes unproved remote stealth hints (`18 H-04`):
        let unproved_snap = TreasuryAuditSnapshot {
            profile: "remote".to_owned(),
            descriptor: WatchOnlyDescriptor::from_uri(&descriptor_uri).unwrap(),
            handle_display: None,
            account_found: true,
            account_balance: Amount::from_credits(100).unwrap(),
            stealth_balance: Amount::from_credits(50).unwrap(),
            total_balance: Amount::from_credits(100).unwrap(),
            account_balance_proved: true,
            stealth_outputs_proved: false,
            proved_total_balance: Amount::from_credits(100).unwrap(),
            matched_outputs: Vec::new(),
        };
        let remote_line = format_watch_only_balance_line(&unproved_snap);
        assert!(
            remote_line.contains("100.000000000000 XCR proved")
                && remote_line.contains("Merkle-proved")
                && remote_line.contains("unproved Stealth hint: 50.000000000000 XCR"),
            "remote_line={remote_line}"
        );

        let audit = watch_only_audit_lines(watch_layout, server_addr).expect("watch_only_audit");
        let joined = audit.join("\n");
        assert!(joined.contains("100.000000000000 XCR"), "audit=\n{joined}");
        assert!(joined.contains("25.500000000000 XCR"), "audit=\n{joined}");
        assert!(joined.contains("125.500000000000 XCR"), "audit=\n{joined}");
        assert!(
            joined.contains("Invoice #4092 =Paid"),
            "decrypted memo missing:\n{joined}"
        );
        assert!(!joined.contains("Not ours"));
        assert!(!joined.contains('\x1b'), "ANSI escape leaked:\n{joined}");
        assert!(
            !joined.contains('\u{202e}'),
            "BiDi override leaked:\n{joined}"
        );

        let csv_path = watch_layout.root.join("treasury_audit.csv");
        let rows = export_watch_only_tax_csv(watch_layout, &csv_path, server_addr)
            .expect("export watch-only CSV");
        assert_eq!(rows, 3);
        let csv_bytes = xcr_secrets::read_owner_only_file(&csv_path).expect("read CSV owner-only");
        let csv_text = String::from_utf8(csv_bytes).expect("utf8 CSV");
        assert!(csv_text.contains("account_balance"));
        assert!(csv_text.contains("stealth_utxo"));
        assert!(csv_text.contains("total_watched_treasury"));
        assert!(csv_text.contains("125.500000000000"));
        assert!(csv_text.contains("Invoice #4092 =Paid"));
        assert!(!csv_text.contains('\x1b'));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    #[test]
    fn watch_only_u128_accumulation_exceeds_u64_max_and_formats_12_decimals() {
        // 12,000,000 XCR * 2 = 24,000,000 XCR = 24_000_000_000_000_000_000 bits > u64::MAX (~18.446M XCR).
        let twelve_million = Amount::from_credits(12_000_000).unwrap();
        let account = Amount::from_bits(5 * BITS_PER_CREDIT + 123_456_789_012);
        let (stealth_bal, total_bal) =
            sum_watched_balances(account, [twelve_million, twelve_million])
                .expect("no u128 overflow");

        assert!(stealth_bal.bits() > u128::from(u64::MAX));
        assert_eq!(stealth_bal, Amount::from_credits(24_000_000).unwrap());
        assert_eq!(format_exact_xcr(stealth_bal), "24000000.000000000000 XCR");
        assert_eq!(format_exact_xcr(total_bal), "24000005.123456789012 XCR");
        assert_eq!(format_decimal_12(total_bal), "24000005.123456789012");

        // Overflow at u128::MAX fails closed instead of wrapping:
        assert!(sum_watched_balances(Amount::ZERO, [Amount::MAX, Amount::from_bits(1)]).is_err());
        assert!(sum_watched_balances(Amount::MAX, [Amount::from_bits(1)]).is_err());
    }

    #[test]
    fn tampered_checksum_and_malformed_watch_descriptors_are_rejected() {
        let tmp = TempLayout::new("watch-tamper");
        let layout = &tmp.layout;
        let _w = create_profile_wallet(layout, Some("@audit.xcr"), "audit-passphrase-88", false)
            .expect("create wallet");
        let valid_uri =
            export_active_watch_descriptor(layout, "audit-passphrase-88").expect("export");

        // 1. Flipping a single hex nibble in the checksum or payload must fail checksum check:
        let mut flipped_csum = valid_uri.clone();
        let last_ch = flipped_csum.pop().unwrap();
        flipped_csum.push(if last_ch == '0' { '1' } else { '0' });
        let err_csum = WatchOnlyDescriptor::from_uri(&flipped_csum).unwrap_err();
        assert!(err_csum.contains("checksum"), "err={err_csum}");

        let mut flipped_body_bytes =
            hex_decode(valid_uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        flipped_body_bytes[10] ^= 0x01;
        let flipped_body_uri =
            format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&flipped_body_bytes));
        assert!(
            WatchOnlyDescriptor::from_uri(&flipped_body_uri)
                .unwrap_err()
                .contains("checksum")
        );

        // 2. Unsupported version byte (even with recomputed checksum!) must be rejected:
        let mut bad_ver = flipped_body_bytes.clone();
        bad_ver[0] = 2;
        let p_end = bad_ver.len() - 4;
        let new_csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&bad_ver[..p_end]]).0;
        bad_ver[p_end..].copy_from_slice(&new_csum[..4]);
        let bad_ver_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&bad_ver));
        assert!(
            WatchOnlyDescriptor::from_uri(&bad_ver_uri)
                .unwrap_err()
                .contains("version")
        );

        // 3. Invalid public key scheme byte (even with recomputed checksum!) must be rejected:
        let mut bad_scheme =
            hex_decode(valid_uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        bad_scheme[33] = 99;
        let p_end = bad_scheme.len() - 4;
        let new_csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&bad_scheme[..p_end]]).0;
        bad_scheme[p_end..].copy_from_slice(&new_csum[..4]);
        let bad_scheme_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&bad_scheme));
        assert!(WatchOnlyDescriptor::from_uri(&bad_scheme_uri).is_err());

        // 4. Wrong prefix, empty body, non-hex, and truncated payloads must be rejected:
        assert!(WatchOnlyDescriptor::from_uri("xcrview1:abcd").is_err());
        assert!(WatchOnlyDescriptor::from_uri("xcrwatch1:").is_err());
        assert!(WatchOnlyDescriptor::from_uri("xcrwatch1:zzzz").is_err());
        assert!(WatchOnlyDescriptor::from_uri(&valid_uri[..40]).is_err());
        assert!(import_watch_only_profile(layout, "bad", &flipped_csum).is_err());
    }

    #[test]
    fn forged_watch_descriptor_with_mismatched_pubkey_is_rejected() {
        let tmp_a = TempLayout::new("watch-c1-a");
        let tmp_b = TempLayout::new("watch-c1-b");
        let _wa = create_profile_wallet(
            &tmp_a.layout,
            Some("@victim.xcr"),
            "victim-passphrase-1",
            false,
        )
        .expect("create victim wallet");
        let _wb = create_profile_wallet(
            &tmp_b.layout,
            Some("@attacker.xcr"),
            "attacker-passphrase-2",
            false,
        )
        .expect("create attacker wallet");

        let uri_a =
            export_active_watch_descriptor(&tmp_a.layout, "victim-passphrase-1").expect("export A");
        let uri_b = export_active_watch_descriptor(&tmp_b.layout, "attacker-passphrase-2")
            .expect("export B");
        let _desc_a = WatchOnlyDescriptor::from_uri(&uri_a).expect("parse A");
        let desc_b = WatchOnlyDescriptor::from_uri(&uri_b).expect("parse B");

        // Raw forged V1 `xcrwatch1:<hex>` with victim's account_address + attacker's account_pubkey
        // inside the binary payload (and valid checksum) MUST still be rejected fail-closed!
        let mut forged =
            hex_decode(uri_a.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).expect("hex A");
        let attacker_pk = xcr_contracts::reward_policy::pay_to_bytes(&desc_b.account_pubkey);
        forged[33..66].copy_from_slice(&attacker_pk);
        let payload_end = forged.len() - 4;
        let csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&forged[..payload_end]]).0;
        forged[payload_end..].copy_from_slice(&csum[..4]);
        let forged_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&forged));

        let err = WatchOnlyDescriptor::from_uri(&forged_uri).unwrap_err();
        assert!(err.contains("does not match account_address"), "err={err}");
        assert!(import_watch_only_profile(&tmp_a.layout, "forged", &forged_uri).is_err());

        // Malformed / unknown / all-zero query parameters on `xcrwatch1:` MUST also be rejected:
        assert!(WatchOnlyDescriptor::from_uri(&format!("{uri_a}?foo=bar")).is_err());
        assert!(
            WatchOnlyDescriptor::from_uri(&format!(
                "{uri_a}?account={}",
                xcr_crypto::format_payable_address(&Address::default())
            ))
            .is_err()
        );
        assert!(WatchOnlyDescriptor::from_uri(&format!("{uri_a}?account=notanaddress")).is_err());
    }

    #[test]
    fn watch_only_streaming_compact_headers_filters_view_tag_and_birthday_without_truncation() {
        let src_tmp = TempLayout::new("watch-compact-src");
        let watch_tmp = TempLayout::new("watch-compact-dst");
        let _created = create_profile_wallet(
            &src_tmp.layout,
            Some("@megavault.xcr"),
            "megavault-pass-99",
            false,
        )
        .expect("create source wallet");
        let uri = export_active_watch_descriptor(&src_tmp.layout, "megavault-pass-99")
            .expect("export watch descriptor");
        import_watch_only_profile(&watch_tmp.layout, "megavault", &uri)
            .expect("import watch profile");
        let desc = load_active_watch_descriptor(&watch_tmp.layout).expect("load watch desc");
        let target_meta = desc.stealth_view_key.meta_address();
        let (mine_out, _, mine_mk) =
            derive_stealth_output_with_memo_key(&target_meta, &[0x51; 32]).unwrap();
        let mine_memo = seal_stealth_memo(&mine_mk, "Q4 Treasury Settlement");
        let other_meta = xcr_crypto::StealthKeypair::from_seed(&[0x98; 32]).meta_address();
        let (other_out, _, _) =
            derive_stealth_output_with_memo_key(&other_meta, &[0x52; 32]).unwrap();

        let target_vt = mine_out.view_tag;
        let other_vt = target_vt.wrapping_add(1);
        let mut headers = Vec::new();
        let mut records = Vec::new();
        for seq in 0..20u64 {
            if seq == 17 {
                headers.push(xcr_p2p::rpc::CompactStealthHeaderWire {
                    seq,
                    view_tag: target_vt,
                    pq_view_tag: target_vt,
                    epoch_hint: 500,
                    short_digest: [
                        mine_out.one_time_address.0[0],
                        mine_out.one_time_address.0[1],
                    ],
                });
                records.push((
                    mine_out.one_time_address,
                    Amount::from_credits(25_000_000).unwrap(),
                    mine_out.ephemeral_pub,
                    mine_out.view_tag,
                    mine_memo.clone(),
                    mine_out.kem_ciphertext.clone(),
                    mine_out.janus_tag,
                    mine_out.out_ciphertext.clone(),
                ));
            } else {
                headers.push(xcr_p2p::rpc::CompactStealthHeaderWire {
                    seq,
                    view_tag: if seq == 2 { target_vt } else { other_vt },
                    pq_view_tag: if seq == 2 { target_vt } else { other_vt },
                    epoch_hint: if seq < 5 { 10 } else { 500 },
                    short_digest: [
                        other_out.one_time_address.0[0],
                        other_out.one_time_address.0[1],
                    ],
                });
                records.push((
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

        let mut server = DatagramEndpoint::bind_loopback(0x77a7_c009, Duration::from_millis(25))
            .expect("bind compact watch mock server");
        let server_addr = server.local_addr();
        let watched_addr = desc.account_address;
        let fetched_seqs = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
        let fetched_bg = Arc::clone(&fetched_seqs);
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
                let resp = match req {
                    NodeRpcRequest::GetAccount { address } if address == watched_addr => {
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(1_000_000_000).unwrap(),
                            nonce: 12,
                            daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince {
                        since_seq, limit, ..
                    } => {
                        let start = (since_seq as usize).min(headers.len());
                        let end = (start + (limit as usize).min(4)).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..end].to_vec(),
                            next_seq: end as u64,
                            total_seq: headers.len() as u64,
                            has_more: end < headers.len(),
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        fetched_bg.lock().unwrap().extend_from_slice(&seqs);
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    other => panic!("unexpected watch compact RPC: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let opts = StealthScanOptions {
            birthday_epoch: Some(100),
            view_tag_filter: Some(target_vt),
            pq_view_tag_filter: Some(target_vt),
            max_headers_per_page: 4,
        };
        let audit = watch_only_audit_lines_with_options(&watch_tmp.layout, server_addr, &opts)
            .expect("compact streaming watch audit");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        // Pre-birthday seq 2 (epoch_hint 10 < 100) AND all non-matching view tags skipped;
        // ONLY seq 17 was fetched via `GetStealthAnnouncementsBySeq`!
        assert_eq!(*fetched_seqs.lock().unwrap(), vec![17u64]);
        let joined = audit.join("\n");
        assert!(
            joined.contains("1025000000.000000000000 XCR"),
            "expected multi-billion u128 total treasury:\n{joined}"
        );
        assert!(
            joined.contains("Q4 Treasury Settlement"),
            "audit=\n{joined}"
        );
    }

    #[test]
    fn export_active_watch_descriptor_respects_rotated_account_binding_and_isolates_decoy() {
        let tmp = TempLayout::new("watch-rotated-binding");
        let layout = &tmp.layout;
        let real_pass = "watch-rotated-real-1";
        let decoy_pass = "watch-rotated-decoy-9";

        let _created =
            create_profile_wallet(layout, Some("@rotatedvault.xcr"), real_pass, false).unwrap();
        let wallet_path = active_wallet_path(layout);
        let network = layout.network_profile();

        // Install a duress decoy slot on the same wallet file:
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

        // 1. In-place SLH-DSA-256s rotation (`account_address == genesis_addr`) exports a valid,
        //    self-verifying `xcrwatch1:...` descriptor that round-trips cleanly through `from_uri`:
        let mut session = WalletSessionService::new(&wallet_path, network)
            .unlock(&ZeroizingPassphrase::new(real_pass.to_owned()))
            .expect("unlock primary");
        let genesis_addr = xcr_sdk::account_keypair(session.network_seed()).address();
        let in_place_binding = xcr_sdk::RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 1,
        };
        session
            .save_account_binding(&in_place_binding)
            .expect("save in-place rotated accountbinding");

        let uri = export_active_watch_descriptor(layout, real_pass)
            .expect("in-place rotated wallet must export valid watch descriptor");
        let decoded = WatchOnlyDescriptor::from_uri(&uri)
            .expect("in-place rotated watch descriptor must pass from_uri verification");
        assert_eq!(decoded.account_address, genesis_addr);
        assert_eq!(decoded.account_pubkey.to_address(), genesis_addr);
        assert_eq!(decoded.handle.as_deref(), Some("rotatedvault"));

        // 2. Cross-wallet rotation (`account_address != genesis_addr`) MUST export, import, persist,
        //    and round-trip cleanly via active signing pubkey + explicit rotated `account_address`
        //    (`MD-18`, `RC1-H1`):
        let cross_wallet_addr = Address::from_bytes([0xab; 32]);
        assert_ne!(cross_wallet_addr, genesis_addr);
        let cross_binding = xcr_sdk::RotatedAccountBinding {
            account_address: cross_wallet_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 3,
        };
        session
            .save_account_binding(&cross_binding)
            .expect("save cross-wallet rotated accountbinding");
        let expected_active_pk = session.active_account().public_key();
        assert_eq!(
            expected_active_pk.scheme,
            xcr_crypto::SignatureScheme::SlhDsa256s
        );
        let cross_uri = export_active_watch_descriptor(layout, real_pass)
            .expect("cross-wallet rotated account must export cleanly (MD-18)");
        assert!(cross_uri.contains("?account=address:"));
        let cross_decoded = WatchOnlyDescriptor::from_uri(&cross_uri)
            .expect("cross-wallet rotated URI must decode cleanly");
        assert_eq!(cross_decoded.account_address, cross_wallet_addr);
        assert_eq!(cross_decoded.account_pubkey, expected_active_pk);
        assert_eq!(cross_decoded.handle.as_deref(), Some("rotatedvault"));

        // Importing onto a cold-treasury watch machine persists BOTH `.watch` and `.watch.account`
        // and reloads the exact rotated `account_address` and active signing `account_pubkey`:
        let watch_tmp = TempLayout::new("watch-rotated-cross-import");
        import_watch_only_profile(&watch_tmp.layout, "treasury", &cross_uri)
            .expect("import cross-wallet rotated watch profile");
        let reloaded = load_active_watch_descriptor(&watch_tmp.layout)
            .expect("reload cross-wallet rotated watch profile");
        assert_eq!(reloaded.account_address, cross_wallet_addr);
        assert_eq!(reloaded.account_pubkey, expected_active_pk);
        assert_eq!(
            reloaded.stealth_view_key.meta_address(),
            cross_decoded.stealth_view_key.meta_address()
        );

        // Live watch-only audit authenticates `GetKeyRecord` and queries `cross_wallet_addr`
        // (NOT `genesis_addr`):
        let mut server = DatagramEndpoint::bind_loopback(0x77a7_c018, Duration::from_millis(25))
            .expect("bind rotated watch audit mock");
        let server_addr = server.local_addr();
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
                let resp = match req {
                    NodeRpcRequest::GetKeyRecord { account } if account == cross_wallet_addr => {
                        NodeRpcResponse::KeyRecordInfo {
                            account,
                            record: Some(xcr_contracts::key_rotation::KeyRecord {
                                generation: 3,
                                active_pubkey: expected_active_pk,
                                escape_root: None,
                                escape_signed_only: false,
                            }),
                        }
                    }
                    NodeRpcRequest::GetAccount { address } if address == cross_wallet_addr => {
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(777).unwrap(),
                            nonce: 5,
                            daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: false,
                        balance: Amount::ZERO,
                        nonce: 0,
                        daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::GetStealthHeadersSince { .. } => {
                        NodeRpcResponse::StealthHeadersSince {
                            headers: Vec::new(),
                            next_seq: 0,
                            total_seq: 0,
                            has_more: false,
                        }
                    }
                    other => panic!("unexpected RPC in rotated watch audit: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let audit_lines = watch_only_audit_lines(&watch_tmp.layout, server_addr)
            .expect("audit cross-wallet rotated watch profile");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let audit_text = audit_lines.join("\n");
        assert!(
            audit_text.contains("777.000000000000 XCR"),
            "audit must report rotated account balance 777 XCR:\n{audit_text}"
        );
        assert!(
            audit_text.contains(&xcr_crypto::format_payable_address(&cross_wallet_addr)),
            "audit must display rotated account address:\n{audit_text}"
        );

        // 3. Decoy session must IGNORE the real wallet's `.accountbinding` and export its own
        //    valid, importable address without leaking the real handle:
        let decoy_uri = export_active_watch_descriptor(layout, decoy_pass)
            .expect("export decoy watch descriptor");
        let decoy_decoded = WatchOnlyDescriptor::from_uri(&decoy_uri)
            .expect("decoy xcrwatch1 URI must decode cleanly");
        assert_ne!(decoy_decoded.account_address, cross_wallet_addr);
        assert_ne!(decoy_decoded.account_address, genesis_addr);
        assert_eq!(decoy_decoded.handle, None);
    }

    #[test]
    fn rc1_h1_rotated_watch_only_authenticates_key_record_rejects_typos_and_fixes_loopback_proof_flags()
     {
        use std::sync::atomic::AtomicU8;

        let src_tmp = TempLayout::new("watch-rc1-h1-src");
        let real_pass = "watch-rc1-h1-pass-99";
        let _created =
            create_profile_wallet(&src_tmp.layout, Some("@vault.xcr"), real_pass, false).unwrap();
        let wallet_path = active_wallet_path(&src_tmp.layout);
        let network = src_tmp.layout.network_profile();

        let mut session = WalletSessionService::new(&wallet_path, network)
            .unlock(&ZeroizingPassphrase::new(real_pass.to_owned()))
            .expect("unlock primary");
        let rotated_addr = Address::from_bytes([0xcd; 32]);
        let binding = xcr_sdk::RotatedAccountBinding {
            account_address: rotated_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        session.save_account_binding(&binding).unwrap();
        let active_pk = session.active_account().public_key();
        assert_eq!(active_pk.scheme, xcr_crypto::SignatureScheme::SlhDsa256s);

        let valid_uri = export_active_watch_descriptor(&src_tmp.layout, real_pass).unwrap();
        assert!(valid_uri.contains("?account=address:"));

        // 1. 1-char corruption in `?account=address:...` MUST be rejected by `from_uri`:
        let mut typo_uri = valid_uri.clone();
        let last = typo_uri.pop().unwrap();
        typo_uri.push(if last == 'a' { 'b' } else { 'a' });
        let typo_err = WatchOnlyDescriptor::from_uri(&typo_uri)
            .expect_err("1-char corruption in ?account=address:... must fail checksum");
        assert!(
            typo_err.contains("Invalid rotated account address"),
            "typo_err={typo_err}"
        );

        // Prepare an offline-imported watch-only profile for live audit tests:
        let watch_tmp = TempLayout::new("watch-rc1-h1-dst");
        import_watch_only_profile(&watch_tmp.layout, "vaultwatch", &valid_uri)
            .expect("air-gapped offline import succeeds when no local node is running");
        let loaded = load_active_watch_descriptor(&watch_tmp.layout).unwrap();
        let (stealth_out, _, memo_key) = derive_stealth_output_with_memo_key(
            &loaded.stealth_view_key.meta_address(),
            &[0x63; 32],
        )
        .unwrap();
        let enc_memo = seal_stealth_memo(&memo_key, "Rotated treasury inflow");
        let stealth_amt = Amount::from_credits(25).unwrap();
        let acct_amt = Amount::from_credits(500).unwrap();

        // Wrong pubkey representing a victim account owned by someone else:
        let wrong_pk = xcr_sdk::account_keypair(&[0xee; 32]).public_key();
        assert_ne!(wrong_pk, active_pk);

        // KeyRecord response mode: 0 = missing (None), 1 = mismatched pubkey, 2 = valid matching KeyRecord
        let mode = Arc::new(AtomicU8::new(0));
        let mode_bg = Arc::clone(&mode);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut server = DatagramEndpoint::bind_loopback(0x77a7_c101, Duration::from_millis(25))
            .expect("bind rc1-h1 mock server");
        let server_addr = server.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetKeyRecord { account } if account == rotated_addr => {
                        let rec = match mode_bg.load(Ordering::SeqCst) {
                            0 => None,
                            1 => Some(xcr_contracts::key_rotation::KeyRecord {
                                generation: 2,
                                active_pubkey: wrong_pk,
                                escape_root: None,
                                escape_signed_only: false,
                            }),
                            _ => Some(xcr_contracts::key_rotation::KeyRecord {
                                generation: 2,
                                active_pubkey: active_pk,
                                escape_root: None,
                                escape_signed_only: false,
                            }),
                        };
                        NodeRpcResponse::KeyRecordInfo {
                            account,
                            record: rec,
                        }
                    }
                    NodeRpcRequest::GetAccount { address } if address == rotated_addr => {
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: acct_amt,
                            nonce: 4,
                            daily_limit: xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    // RC2-H1a: Dummy `base_addr = active_pk.to_address()` MUST NEVER be queried!
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        if since_seq == 0 {
                            NodeRpcResponse::StealthHeadersSince {
                                headers: vec![xcr_p2p::rpc::CompactStealthHeaderWire {
                                    seq: 0,
                                    view_tag: stealth_out.view_tag,
                                    pq_view_tag: stealth_out.view_tag,
                                    epoch_hint: 1,
                                    short_digest: [
                                        stealth_out.one_time_address.0[0],
                                        stealth_out.one_time_address.0[1],
                                    ],
                                }],
                                next_seq: 1,
                                total_seq: 1,
                                has_more: false,
                            }
                        } else {
                            NodeRpcResponse::StealthHeadersSince {
                                headers: Vec::new(),
                                next_seq: 1,
                                total_seq: 1,
                                has_more: false,
                            }
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let recs = seqs
                            .into_iter()
                            .filter(|&s| s == 0)
                            .map(|s| {
                                (
                                    s,
                                    (
                                        stealth_out.one_time_address,
                                        stealth_amt,
                                        stealth_out.ephemeral_pub,
                                        stealth_out.view_tag,
                                        enc_memo.clone(),
                                        stealth_out.kem_ciphertext.clone(),
                                        stealth_out.janus_tag,
                                        stealth_out.out_ciphertext.clone(),
                                    ),
                                )
                            })
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    other => panic!("unexpected RPC in rc1-h1 test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 2a. Missing on-chain KeyRecord (forged `?account=address:<unrotated_victim>`) fails closed:
        mode.store(0, Ordering::SeqCst);
        let err_missing = watch_only_proof_summary_with_options(
            &watch_tmp.layout,
            server_addr,
            &StealthScanOptions::default(),
        )
        .expect_err("missing on-chain KeyRecord must fail closed");
        assert!(
            err_missing.contains(
                "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain"
            ),
            "err_missing={err_missing}"
        );

        // 2b. Mismatched on-chain KeyRecord active_pubkey fails closed:
        mode.store(1, Ordering::SeqCst);
        let err_mismatch = watch_only_proof_summary_with_options(
            &watch_tmp.layout,
            server_addr,
            &StealthScanOptions::default(),
        )
        .expect_err("mismatched on-chain KeyRecord active_pubkey must fail closed");
        assert!(
            err_mismatch.contains(
                "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain"
            ),
            "err_mismatch={err_mismatch}"
        );

        // 2c. Online `import_watch_only_profile` rejects immediately when local node reports a
        //     mismatched KeyRecord, leaving zero `.watch` / `.watch.account` files on disk:
        let online_tmp = TempLayout::new("watch-rc1-h1-online-reject");
        online_tmp.layout.ensure_dirs().unwrap();
        let _lock = xcr_console_node::try_acquire_node_lock(&online_tmp.layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&online_tmp.layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();
        let import_err = import_watch_only_profile(&online_tmp.layout, "spoofed", &valid_uri)
            .expect_err("online import must reject mismatched on-chain KeyRecord");
        assert!(
            import_err.contains("SECURITY ALERT"),
            "import_err={import_err}"
        );
        let rejected_wallet = profile_wallet_path(&online_tmp.layout, "spoofed");
        assert!(!watch_sidecar_path(&rejected_wallet).exists());
        assert!(!watch_rotated_account_sidecar_path(&rejected_wallet).exists());

        // 3. Legitimate rotated account with matching on-chain KeyRecord succeeds AND reports
        //    exact local-loopback proof flags matching Squad C7 unrotated semantics:
        mode.store(2, Ordering::SeqCst);
        let summary = watch_only_proof_summary_with_options(
            &watch_tmp.layout,
            server_addr,
            &StealthScanOptions::default(),
        )
        .expect("matching on-chain KeyRecord must succeed");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert!(!summary.account_balance_proved);
        assert!(!summary.stealth_outputs_proved);
        assert_eq!(summary.proved_total_balance, Amount::ZERO);
        assert_eq!(summary.account_balance, acct_amt);
        assert_eq!(summary.unspent_stealth_balance, stealth_amt);
        assert_eq!(summary.total_balance, Amount::from_credits(525).unwrap());
    }

    #[test]
    fn watched_stealth_utxo_debug_redacts_decrypted_memo() {
        let memo_secret = "CONFIDENTIAL_PAYROLL_INVOICE_994821";
        let with_memo = WatchedStealthUtxo {
            one_time_address: Address::default(),
            amount: Amount::from_credits(42).unwrap(),
            decrypted_memo: Some(memo_secret.to_owned()),
        };
        let dbg_some = format!("{with_memo:?}");
        assert!(
            !dbg_some.contains(memo_secret),
            "WatchedStealthUtxo Debug leaked decrypted_memo: {dbg_some}"
        );
        assert!(
            dbg_some.contains("decrypted_memo: \"[REDACTED]\""),
            "expected redacted decrypted_memo in Debug output: {dbg_some}"
        );

        let without_memo = WatchedStealthUtxo {
            one_time_address: Address::default(),
            amount: Amount::ZERO,
            decrypted_memo: None,
        };
        let dbg_none = format!("{without_memo:?}");
        assert!(dbg_none.contains("decrypted_memo: \"[REDACTED]\""));
        drop(with_memo);
        drop(without_memo);
    }
}
