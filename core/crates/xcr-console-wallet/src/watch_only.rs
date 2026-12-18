// SPDX-License-Identifier: Apache-2.0
//! Watch-only & cold-treasury audit mode (`IFR-19`): canonical `xcrwatch1:` descriptor codec,
//! zero-seed `<wallet>.watch` (`XCRWCH01`) profile sidecars, live `Account` + `StealthUtxo`
//! treasury auditing with decrypted `StealthViewKey` memos, and spreadsheet-safe CSV tax/audit export.

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_crypto::{
    PublicKey, STEALTH_VIEW_KEY_BYTES, SignatureScheme, StealthOutput, StealthViewKey, ct_eq_slice,
    domain_hash, open_legacy_stealth_memo_v1, open_stealth_memo, zeroize_bytes, zeroize_vec,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2};
use xcr_sdk::{ZeroizingPassphrase, hex_decode, hex_encode};
use xcr_types::{Address, Amount, Hash32};

use crate::ops::open_wallet_for_layout;
use crate::passphrase::PIN_REFUSED;
use crate::profiles::{
    active_profile_name, active_wallet_path, normalize_profile_slug, profile_wallet_path,
    read_claimed_handle_norm, read_pending_handle_norm, read_wallet_handle_display,
    write_active_profile,
};
use crate::rpc_fast::rpc_call_bounded_patience;

/// Canonical URI prefix for watch-only cold-treasury descriptors (`xcrwatch1:<hex>`).
pub const WATCH_ONLY_URI_PREFIX: &str = "xcrwatch1:";

/// Canonical wire version for `xcrwatch1:` descriptors.
pub const WATCH_ONLY_URI_VERSION: u8 = 1;

/// Domain-separation tag for the 4-byte `xcrwatch1:` integrity checksum.
pub const WATCH_ONLY_CHECKSUM_DOMAIN: &str = "XCR.WATCH_ONLY.URI.V1";

/// On-disk header magic for `<wallet_path>.watch` watch-only profile sidecars.
pub const WATCH_ONLY_FILE_MAGIC: &str = "XCRWCH01";

/// Maximum UTF-8 byte length of the optional handle hint inside an `xcrwatch1:` descriptor.
pub const MAX_WATCH_HANDLE_BYTES: usize = 40;

const FIXED_HEADER_LEN: usize = 1 + 32 + 33 + STEALTH_VIEW_KEY_BYTES + 1;
const CHECKSUM_LEN: usize = 4;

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

impl WatchOnlyDescriptor {
    /// Encodes this descriptor into the canonical `xcrwatch1:<hex>` URI format:
    /// `version(1) || account_address(32) || account_pubkey(33) || stealth_view_key(128) || handle_len(1) || handle_utf8(0..=40) || checksum(4)`.
    pub fn to_uri(&self) -> Result<String, String> {
        if self.account_pubkey.to_address() != self.account_address {
            return Err(
                "Watch-only descriptor account public key does not match account address."
                    .to_owned(),
            );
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
        let handle_bytes = clean_handle.as_deref().map_or(&[][..], str::as_bytes);

        let mut payload = Vec::with_capacity(FIXED_HEADER_LEN + handle_bytes.len() + CHECKSUM_LEN);
        payload.push(WATCH_ONLY_URI_VERSION);
        payload.extend_from_slice(self.account_address.as_bytes());
        payload.extend_from_slice(&pubkey_to_bytes33(&self.account_pubkey));

        let mut vk_bytes = self.stealth_view_key.to_bytes();
        payload.extend_from_slice(&vk_bytes);
        zeroize_bytes(&mut vk_bytes);

        payload.push(handle_bytes.len() as u8);
        payload.extend_from_slice(handle_bytes);

        let csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&payload]).0;
        payload.extend_from_slice(&csum[..CHECKSUM_LEN]);

        let uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&payload));
        zeroize_vec(&mut payload);
        Ok(uri)
    }

    /// Parses and validates a canonical `xcrwatch1:<hex>` watch-only descriptor URI, checking
    /// length bounds, constant-time 4-byte domain checksum, version, public key scheme,
    /// `StealthViewKey`, and UTF-8 handle framing.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
        let hex_body = uri
            .trim()
            .strip_prefix(WATCH_ONLY_URI_PREFIX)
            .ok_or_else(|| {
                "Invalid watch-only descriptor prefix (expected `xcrwatch1:...`).".to_owned()
            })?;
        if hex_body.is_empty() {
            return Err("Empty `xcrwatch1:...` watch-only descriptor.".to_owned());
        }
        let mut raw = hex_decode(hex_body)
            .ok_or_else(|| "Malformed hex in `xcrwatch1:...` watch-only descriptor.".to_owned())?;
        let parsed = Self::decode_raw_bytes(&raw);
        zeroize_vec(&mut raw);
        parsed
    }

    fn decode_raw_bytes(raw: &[u8]) -> Result<Self, String> {
        let min_len = FIXED_HEADER_LEN + CHECKSUM_LEN;
        let max_len = FIXED_HEADER_LEN + MAX_WATCH_HANDLE_BYTES + CHECKSUM_LEN;
        if raw.len() < min_len || raw.len() > max_len {
            return Err("Invalid `xcrwatch1:...` watch-only descriptor length.".to_owned());
        }

        let payload_end = raw.len() - CHECKSUM_LEN;
        let expected_csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&raw[..payload_end]]).0;
        if !ct_eq_slice(&expected_csum[..CHECKSUM_LEN], &raw[payload_end..]) {
            return Err(
                "Watch-only descriptor checksum mismatch (corrupted or tampered URI).".to_owned(),
            );
        }

        let version = raw[0];
        if version != WATCH_ONLY_URI_VERSION {
            return Err(format!(
                "Unsupported watch-only descriptor version {version} (expected {WATCH_ONLY_URI_VERSION})."
            ));
        }

        let handle_len = raw[194] as usize;
        if handle_len > MAX_WATCH_HANDLE_BYTES || payload_end != FIXED_HEADER_LEN + handle_len {
            return Err("Malformed watch-only descriptor handle length framing.".to_owned());
        }

        let mut addr_arr = [0u8; 32];
        addr_arr.copy_from_slice(&raw[1..33]);
        let account_address = Address::from_bytes(addr_arr);

        let account_pubkey = pubkey_from_bytes33(&raw[33..66]).ok_or_else(|| {
            "Invalid 33-byte Account public key in watch-only descriptor.".to_owned()
        })?;
        if account_pubkey.to_address() != account_address {
            return Err(
                "Watch-only descriptor account public key does not match account address (forged or tampered URI)."
                    .to_owned(),
            );
        }

        let stealth_view_key = StealthViewKey::from_bytes(&raw[66..194]).ok_or_else(|| {
            "Invalid 128-byte StealthViewKey in watch-only descriptor.".to_owned()
        })?;

        let handle = if handle_len == 0 {
            None
        } else {
            let raw_handle = core::str::from_utf8(&raw[195..195 + handle_len])
                .map_err(|_| "Watch-only descriptor handle is not valid UTF-8.".to_owned())?;
            if raw_handle.chars().any(is_unsafe_terminal_char) {
                return Err(
                    "Watch-only descriptor handle contains unsafe control or BiDi characters."
                        .to_owned(),
                );
            }
            let cleaned = raw_handle.trim().to_ascii_lowercase();
            if cleaned.is_empty() {
                return Err(
                    "Watch-only descriptor non-zero handle cannot be whitespace-only.".to_owned(),
                );
            }
            Some(cleaned)
        };

        Ok(Self {
            account_address,
            account_pubkey,
            stealth_view_key,
            handle,
        })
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

fn pubkey_to_bytes33(pk: &PublicKey) -> [u8; 33] {
    xcr_node::pay_to_bytes(pk)
}

fn pubkey_from_bytes33(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

/// Returns `<wallet_path>.watch` (`wallet.xcr.watch` or `wallets/<profile>.wallet.watch`).
pub(crate) fn watch_sidecar_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_owned();
    os.push(".watch");
    PathBuf::from(os)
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

pub(crate) fn load_watch_descriptor(wallet_path: &Path) -> Result<WatchOnlyDescriptor, String> {
    let watch_path = watch_sidecar_path(wallet_path);
    let mut raw_bytes = fs::read(&watch_path)
        .map_err(|_| "Watch-only profile file (.watch) could not be read.".to_owned())?;
    let parsed = (|| -> Result<WatchOnlyDescriptor, String> {
        let text = core::str::from_utf8(&raw_bytes)
            .map_err(|_| "Watch-only profile file (.watch) is not valid UTF-8.".to_owned())?;
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(magic) = lines.next() else {
            return Err("Watch-only profile file (.watch) is empty.".to_owned());
        };
        if magic != WATCH_ONLY_FILE_MAGIC {
            return Err(
                "Watch-only profile file (.watch) does not have a valid XCRWCH01 header."
                    .to_owned(),
            );
        }
        let Some(uri_line) = lines.next() else {
            return Err(
                "Watch-only profile file (.watch) is missing its xcrwatch1:... descriptor."
                    .to_owned(),
            );
        };
        if lines.next().is_some() {
            return Err(
                "Watch-only profile file (.watch) contains unexpected trailing lines.".to_owned(),
            );
        }
        WatchOnlyDescriptor::from_uri(uri_line)
    })();
    zeroize_vec(&mut raw_bytes);
    parsed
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
/// any active handle hint, zeroizes all seed buffers, and returns the `xcrwatch1:...` descriptor.
pub fn export_active_watch_descriptor(layout: &Layout, passphrase: &str) -> Result<String, String> {
    if is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is already watch-only and holds no spending seed to unlock.".to_owned(),
        );
    }
    let pin = ZeroizingPassphrase::new(passphrase.to_owned());
    let wallet = open_wallet_for_layout(layout, &pin)?;
    let mut master = xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?;
    let network = layout.network_profile();
    let mut net_seed = xcr_sdk::network_seed(&master, network);
    xcr_sdk::wipe_bytes(&mut master);

    let account_kp = xcr_sdk::account_keypair(&net_seed);
    let account_address = account_kp.address();
    let account_pubkey = account_kp.public_key();
    let stealth_view_key = xcr_sdk::wallet_keys::stealth_view_key(&net_seed);
    xcr_sdk::wipe_bytes(&mut net_seed);

    let handle =
        read_claimed_handle_norm(wallet.path()).or_else(|| read_pending_handle_norm(wallet.path()));

    let descriptor = WatchOnlyDescriptor {
        account_address,
        account_pubkey,
        stealth_view_key,
        handle,
    };
    descriptor.to_uri()
}

/// Validates `descriptor_uri`, refuses to overwrite any existing full spending `.wallet` file for
/// `profile_name`, writes `<profile_wallet_path>.watch` (`XCRWCH01\n<xcrwatch1:...>\n`) with owner-only
/// `0600` permissions, switches the active profile to `profile_name`, and returns a summary.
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
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }

    let mut canonical_uri = desc.to_uri()?;
    let mut file_bytes = format!("{WATCH_ONLY_FILE_MAGIC}\n{canonical_uri}\n").into_bytes();
    let mut uri_bytes = std::mem::take(&mut canonical_uri).into_bytes();
    zeroize_vec(&mut uri_bytes);

    let watch_path = watch_sidecar_path(&wallet_path);
    let write_res = xcr_sdk::owner_only::write_owner_only_file(&watch_path, &file_bytes);
    zeroize_vec(&mut file_bytes);
    write_res.map_err(|e| e.to_string())?;

    write_active_profile(layout, &slug)?;

    let meta = desc.stealth_view_key.meta_address();
    if let Ok(node_addr) = xcr_console_node::local_rpc(layout) {
        let _ = rpc_call_bounded_patience(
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

#[derive(Clone, Debug)]
struct WatchedStealthUtxo {
    one_time_address: Address,
    amount: Amount,
    decrypted_memo: Option<String>,
}

struct TreasuryAuditSnapshot {
    profile: String,
    descriptor: WatchOnlyDescriptor,
    handle_display: Option<String>,
    account_found: bool,
    account_balance: Amount,
    stealth_balance: Amount,
    total_balance: Amount,
    matched_outputs: Vec<WatchedStealthUtxo>,
}

fn collect_watch_only_snapshot(
    layout: &Layout,
    node_addr: SocketAddr,
) -> Result<TreasuryAuditSnapshot, String> {
    let wallet_path = active_wallet_path(layout);
    let descriptor = load_active_watch_descriptor(layout)?;
    let profile = active_profile_name(layout);
    let handle_display =
        read_wallet_handle_display(&wallet_path).or_else(|| descriptor.display_handle());

    let (account_found, account_balance) = match xcr_p2p::rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount {
            address: descriptor.account_address,
        },
        Duration::from_secs(5),
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?
    {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => (true, balance),
        NodeRpcResponse::AccountInfo { found: false, .. } => (false, Amount::ZERO),
        NodeRpcResponse::Error(msg) => return Err(sanitize_terminal_text(&msg)),
        _ => return Err("Unexpected reply from node when querying watched Account.".to_owned()),
    };

    let announced = fetch_live_stealth_outputs(node_addr)?;
    let matched_outputs = scan_watched_stealth_outputs(&descriptor.stealth_view_key, &announced);

    let mut stealth_bits = 0u64;
    for item in &matched_outputs {
        stealth_bits = stealth_bits.saturating_add(item.amount.bits());
    }
    let stealth_balance = Amount::from_bits(stealth_bits);
    let total_balance = Amount::from_bits(
        account_balance
            .bits()
            .saturating_add(stealth_balance.bits()),
    );

    Ok(TreasuryAuditSnapshot {
        profile,
        descriptor,
        handle_display,
        account_found,
        account_balance,
        stealth_balance,
        total_balance,
        matched_outputs,
    })
}

fn fetch_live_stealth_outputs(node_addr: SocketAddr) -> Result<Vec<StealthOutputRecordV2>, String> {
    match xcr_p2p::fetch_all_stealth_outputs(node_addr, Duration::from_millis(3_500)) {
        Ok(list) => Ok(list),
        Err(_) => match rpc_call_bounded_patience(
            node_addr,
            &NodeRpcRequest::GetStealthOutputs,
            Duration::from_millis(2_000),
        ) {
            Ok(NodeRpcResponse::StealthOutputs { outputs }) => Ok(outputs
                .into_iter()
                .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                .collect()),
            Ok(NodeRpcResponse::Error(msg)) => Err(sanitize_terminal_text(&msg)),
            Ok(_) => Err("Unexpected reply from node when fetching stealth outputs.".to_owned()),
            Err(e) => Err(sanitize_terminal_text(&e.to_string())),
        },
    }
}

fn scan_watched_stealth_outputs(
    view_key: &StealthViewKey,
    outputs: &[StealthOutputRecordV2],
) -> Vec<WatchedStealthUtxo> {
    let mut seen_addresses = BTreeSet::new();
    let mut matched = Vec::new();

    for (one_time_address, utxo_amt, ephemeral_pub, view_tag, enc_memo, kem_ct) in outputs {
        if utxo_amt.bits() == 0 || seen_addresses.contains(one_time_address) {
            continue;
        }
        let candidate = StealthOutput {
            ephemeral_pub: *ephemeral_pub,
            kem_ciphertext: kem_ct.clone(),
            view_tag: *view_tag,
            one_time_address: *one_time_address,
        };
        let Some((mut stealth_tweak, mut memo_key)) =
            view_key.scan_and_open_with_memo_key(&candidate)
        else {
            continue;
        };
        let dec_memo = open_stealth_memo(&memo_key, enc_memo)
            .or_else(|| open_legacy_stealth_memo_v1(&memo_key, enc_memo))
            .or_else(|| open_legacy_stealth_memo_v1(&stealth_tweak, enc_memo))
            .map(|m| sanitize_terminal_text(&m))
            .filter(|m| !m.is_empty());
        zeroize_bytes(&mut stealth_tweak);
        zeroize_bytes(&mut memo_key);

        seen_addresses.insert(*one_time_address);
        matched.push(WatchedStealthUtxo {
            one_time_address: *one_time_address,
            amount: *utxo_amt,
            decrypted_memo: dec_memo,
        });
    }

    matched
}

pub(crate) fn watch_only_balance_line(
    layout: &Layout,
    node_addr: SocketAddr,
) -> Result<String, String> {
    let snap = collect_watch_only_snapshot(layout, node_addr)?;
    Ok(format!(
        "[WATCH-ONLY] {} (Account: {} + Stealth: {})",
        format_exact_xcr(snap.total_balance),
        format_exact_xcr(snap.account_balance),
        format_exact_xcr(snap.stealth_balance)
    ))
}

/// Loads `<active_wallet_path>.watch`, queries live `Account` balance, scans V2 announced stealth
/// outputs with `StealthViewKey::scan_and_open_with_memo_key`, decrypts memos via
/// `xcr_crypto::open_stealth_memo` (passing all rendered memo strings through
/// [`sanitize_terminal_text`]), checks live unspent `StealthUtxo` amounts, and formats a crisp
/// cold-treasury audit report.
pub fn watch_only_audit_lines(
    layout: &Layout,
    node_addr: SocketAddr,
) -> Result<Vec<String>, String> {
    let snap = collect_watch_only_snapshot(layout, node_addr)?;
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
    lines.push(sanitize_terminal_text(&format!(
        "Account balance:  {acct_note}"
    )));
    lines.push(sanitize_terminal_text(&format!(
        "Stealth balance:  {} ({} unspent output(s))",
        format_exact_xcr(snap.stealth_balance),
        snap.matched_outputs.len()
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
    let snap = collect_watch_only_snapshot(layout, node_addr)?;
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
            &format_decimal_6(snap.account_balance),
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
                &format_decimal_6(utxo.amount),
                &clean_memo,
            ],
        );
        rows += 1;
    }

    let summary_memo = format!(
        "Account + {} unspent stealth output(s)",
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
            &format_decimal_6(snap.total_balance),
            &summary_memo,
        ],
    );
    rows += 1;

    if let Some(parent) = out_csv.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    xcr_sdk::owner_only::write_owner_only_file(out_csv, csv.as_bytes())
        .map_err(|e| e.to_string())?;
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

fn format_exact_xcr(amount: Amount) -> String {
    format!("{} XCR", format_decimal_6(amount))
}

fn format_decimal_6(amount: Amount) -> String {
    let bits = amount.bits();
    format!("{}.{:06}", bits / 1_000_000, bits % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use xcr_console_node::TempLayout;
    use xcr_crypto::{derive_stealth_output_with_memo_key, seal_stealth_memo};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};

    use crate::ops::{
        balance_line, create_profile_wallet, receive_address, send_payment, with_network_lock,
    };
    use crate::profiles::{has_active_wallet, list_wallet_profiles, switch_wallet_profile};

    #[test]
    fn export_watch_descriptor_matches_wallet_stealth_meta_address_and_short_code_bit_for_bit() {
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

        let decoded = WatchOnlyDescriptor::from_uri(&uri).expect("parse exported xcrwatch1 URI");
        assert_eq!(
            xcr_crypto::format_payable_address(&decoded.account_address),
            created.address
        );
        assert_eq!(decoded.account_pubkey.to_address(), decoded.account_address);
        assert_eq!(decoded.display_handle().as_deref(), Some("@treasury.xcr"));

        // Compare `StealthViewKey::meta_address()` bit-for-bit against `cli_stealth_address` & `receive_address`:
        let wallet_file =
            xcr_wallet::WalletFile::with_passphrase(active_wallet_path(layout), pin.clone());
        let (cli_acct_addr, cli_stealth_uri) = with_network_lock(layout.network_profile(), || {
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
        let raw_master_seed = xcr_wallet::load_master_seed(&src_wallet).expect("master seed");
        let raw_network_seed =
            xcr_sdk::network_seed(&raw_master_seed, src_layout.network_profile());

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
        let disk_bytes = fs::read(&cold_watch_path).expect("read .wallet.watch");
        assert!(!xcr_sdk::is_wallet_file_bytes(&disk_bytes));
        assert!(
            !disk_bytes
                .windows(32)
                .any(|w| w == raw_master_seed || w == raw_network_seed),
            "no master or network seed bytes may appear on disk"
        );
        let hex_master = hex_encode(&raw_master_seed);
        let hex_net = hex_encode(&raw_network_seed);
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

        // Spin up a lightweight local UDP `DatagramEndpoint` mock node to verify live
        // `StealthViewKey` scanning, encrypted memo decryption + terminal sanitization,
        // `balance_line` (`[WATCH-ONLY] ...`), `watch_only_audit_lines`, and CSV export!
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

        let mut server = DatagramEndpoint::bind_loopback(0x77a7_c001, Duration::from_millis(50))
            .expect("bind mock UDP RPC node");
        let server_addr = server.local_addr();
        // Write `bound_port` into `watch_layout.node_dir()` so `local_rpc(watch_layout)` & `balance_line` connect:
        watch_layout.ensure_dirs().unwrap();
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
                        epoch: xcr_types::EpochId(7),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                    },
                    NodeRpcRequest::GetNetworkTelemetry => NodeRpcResponse::NetworkTelemetry {
                        epoch: xcr_types::EpochId(7),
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
                            daily_limit: xcr_types::DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetStealthOutputsV2 => {
                        let mut page = vec![
                            (
                                other_out.one_time_address,
                                Amount::from_credits(999).unwrap(),
                                other_out.ephemeral_pub,
                                other_out.view_tag,
                                other_enc_memo.clone(),
                                other_out.kem_ciphertext.clone(),
                            ),
                            (
                                stealth_out.one_time_address,
                                Amount::from_bits(25_500_000),
                                stealth_out.ephemeral_pub,
                                stealth_out.view_tag,
                                encrypted_memo.clone(),
                                stealth_out.kem_ciphertext.clone(),
                            ),
                        ];
                        page.sort_by_key(|item| *item.0.as_bytes());
                        NodeRpcResponse::StealthOutputsV2 { outputs: page }
                    }
                    NodeRpcRequest::GetStealthOutputsAfter { .. } => {
                        NodeRpcResponse::StealthOutputsV2 {
                            outputs: Vec::new(),
                        }
                    }
                    NodeRpcRequest::PublishStealthAddress { .. } => {
                        published_bg.store(true, Ordering::Relaxed);
                        NodeRpcResponse::StealthAddressPublished {
                            id: expected_meta_id,
                        }
                    }
                    NodeRpcRequest::ClaimStealthUtxo { .. } => {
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
            "[WATCH-ONLY] 125.500000 XCR (Account: 100.000000 XCR + Stealth: 25.500000 XCR)"
        );

        let audit = watch_only_audit_lines(watch_layout, server_addr).expect("watch_only_audit");
        let joined = audit.join("\n");
        assert!(joined.contains("100.000000 XCR"), "audit=\n{joined}");
        assert!(joined.contains("25.500000 XCR"), "audit=\n{joined}");
        assert!(joined.contains("125.500000 XCR"), "audit=\n{joined}");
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
        let csv_text = fs::read_to_string(&csv_path).expect("read CSV");
        assert!(csv_text.contains("account_balance"));
        assert!(csv_text.contains("stealth_utxo"));
        assert!(csv_text.contains("total_watched_treasury"));
        assert!(csv_text.contains("125.500000"));
        assert!(csv_text.contains("Invoice #4092 =Paid"));
        assert!(!csv_text.contains('\x1b'));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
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
        let desc_a = WatchOnlyDescriptor::from_uri(&uri_a).expect("parse A");
        let desc_b = WatchOnlyDescriptor::from_uri(&uri_b).expect("parse B");

        // `to_uri` rejects mismatched (account_address, account_pubkey):
        let mismatched = WatchOnlyDescriptor {
            account_address: desc_a.account_address,
            account_pubkey: desc_b.account_pubkey,
            stealth_view_key: desc_a.stealth_view_key.clone(),
            handle: desc_a.handle.clone(),
        };
        assert!(
            mismatched
                .to_uri()
                .unwrap_err()
                .contains("does not match account address")
        );

        // Forge raw bytes with victim's account_address + attacker's account_pubkey and a valid checksum:
        let mut forged =
            hex_decode(uri_a.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).expect("hex A");
        let attacker_pk = pubkey_to_bytes33(&desc_b.account_pubkey);
        forged[33..66].copy_from_slice(&attacker_pk);
        let payload_end = forged.len() - CHECKSUM_LEN;
        let csum = domain_hash(WATCH_ONLY_CHECKSUM_DOMAIN, &[&forged[..payload_end]]).0;
        forged[payload_end..].copy_from_slice(&csum[..CHECKSUM_LEN]);
        let forged_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&forged));

        let err = WatchOnlyDescriptor::from_uri(&forged_uri).unwrap_err();
        assert!(err.contains("does not match account address"), "err={err}");
        assert!(import_watch_only_profile(&tmp_a.layout, "forged", &forged_uri).is_err());
    }
}
