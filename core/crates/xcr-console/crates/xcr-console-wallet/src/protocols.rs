// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end Credits Console wallet wrappers delegating 100% to `xcr-wallet` for:
//! - Shielded-pool era revival & Suite `0x03` emergency exit manifest parsers (`[S5-E1]`)
//! - `IFR-15` cross-chain HTLC atomic swap offers & 2-of-3 P2P fiat escrow (`atomic_swaps`, `fiat_escrow`)
//! - `OFFLINE.md` offline allowances & relayed payments (`offline`)
//! - `UPGRADES.md §12` constitutional holder-consent signals & tallies (`polls`)
//! - Stage-2 Node RPCs `235–240` (`node_rpc`)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::ZeroizingPassphrase;
use xcr_stark_circuits::pool::{
    EmergencyExitOpening, Note, SunsetTrigger, TurnstileSunsetCondition, digest_from_bytes,
};
use xcr_stark_circuits::pool_air::NullifierGapWitness;
use xcr_stark_circuits::pool_tx::address_from_uri;
use xcr_wallet::fiat_escrow::LocalFiatEscrow;
use xcr_wallet::node_rpc::{
    FeeMarketSnapshot, LocalityBridgeStatusSnapshot, StateCommitmentSnapshot,
    WorkCreditRateSnapshot,
};
use xcr_wallet::offline::{self, OfflineAction, OfflineCtx, OfflineView};
use xcr_wallet::polls::BuiltHolderSignal;
use xcr_wallet::pq_wallet::{EmergencyPoolExitRequest, EraMigrationRevivalRequest};

use crate::ops::open_wallet_for_layout;
use crate::session_service::WalletSessionService;

const OFFLINE_DUMMY_NODE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn require_spending_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::WalletFile, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    open_wallet_for_layout(layout, pin)
}

fn offline_network_label(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => "practice",
    }
}

fn parse_kv_file(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "malformed key=value line `{}`",
                sanitize_terminal_text(line)
            ));
        };
        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    Ok(map)
}

fn req_field<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    map.get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required field `{key}`"))
}

fn parse_u64_pair(text: &str, label: &str) -> Result<(u64, u64), String> {
    let (a, b) = text
        .split_once(':')
        .or_else(|| text.split_once(','))
        .ok_or_else(|| format!("{label} must be formatted as `<lo>:<hi>`"))?;
    let lo = a
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} first u64 invalid"))?;
    let hi = b
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} second u64 invalid"))?;
    Ok((lo, hi))
}

// ============================================================================================== //
// Shielded Pool Era Revival & Suite `0x03` Emergency Exit Manifest Parsers (`[S5-E1]`)           //
// ============================================================================================== //

/// Parses an [`EraMigrationRevivalRequest`] from a key=value manifest file with optional CLI
/// overrides (matching `xcr-cli revive-retired-note`, `[S5-E1]`).
pub fn parse_revival_request_text(
    text: &str,
    position_override: Option<u64>,
    active_era_override: Option<u32>,
    recipient_override: Option<&str>,
    memo_override: Option<&str>,
) -> Result<EraMigrationRevivalRequest, String> {
    let map = parse_kv_file(text)?;

    let parse_rpo = |hex: &str, label: &str| {
        let bytes = xcr_sdk::hex_decode_array::<32>(hex.trim())
            .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
        digest_from_bytes(&bytes)
            .ok_or_else(|| format!("{label} is not a canonical Goldilocks RPO digest"))
    };
    let parse_r3 = |hex: &str, label: &str| {
        let bytes = xcr_sdk::hex_decode_array::<24>(hex.trim())
            .ok_or_else(|| format!("{label} must be 48 hex characters (3 Goldilocks limbs)"))?;
        let mut padded = [0u8; 32];
        padded[..24].copy_from_slice(&bytes);
        let d = digest_from_bytes(&padded)
            .ok_or_else(|| format!("{label} is not a canonical 3-limb Goldilocks tuple"))?;
        Ok::<_, String>([d[0], d[1], d[2]])
    };
    let parse_rpo_list = |csv: &str, label: &str| {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| parse_rpo(h, label))
            .collect::<Result<Vec<_>, String>>()
    };

    let retired_global_position = match position_override {
        Some(pos) => pos,
        None => req_field(&map, "retired_global_position")?
            .parse::<u64>()
            .map_err(|_| "invalid `retired_global_position` u64".to_owned())?,
    };
    let active_era = match active_era_override {
        Some(era) => era,
        None => req_field(&map, "active_era")?
            .parse::<u32>()
            .map_err(|_| "invalid `active_era` u32".to_owned())?,
    };
    let owner = parse_rpo(req_field(&map, "note_owner")?, "note_owner")?;
    let value = req_field(&map, "note_value")?
        .parse::<u64>()
        .map_err(|_| "invalid `note_value` u64 (bits)".to_owned())?;
    let r = parse_r3(req_field(&map, "note_r")?, "note_r")?;
    let asset_id = match map.get("note_asset_id").map(String::as_str) {
        Some(h) if !h.is_empty() => xcr_sdk::hex_decode_array::<32>(h)
            .ok_or_else(|| "`note_asset_id` must be 64 hex characters".to_owned())?,
        _ => [0u8; 32],
    };
    let script_root = match map.get("note_script_root").map(String::as_str) {
        Some(h) if !h.is_empty() => xcr_sdk::hex_decode_array::<32>(h)
            .ok_or_else(|| "`note_script_root` must be 64 hex characters".to_owned())?,
        _ => [0u8; 32],
    };
    let note_memo = match map.get("note_memo_hex").map(String::as_str) {
        Some(h) if !h.is_empty() => {
            xcr_sdk::hex_decode(h).ok_or_else(|| "`note_memo_hex` must be valid hex".to_owned())?
        }
        _ => map
            .get("note_memo")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default(),
    };
    let diversifier = match map.get("note_diversifier").map(String::as_str) {
        Some(h) if !h.is_empty() => xcr_sdk::hex_decode_array::<16>(h)
            .ok_or_else(|| "`note_diversifier` must be 32 hex characters".to_owned())?,
        _ => [0u8; 16],
    };
    let old_note = Note {
        owner,
        value,
        r,
        memo: note_memo,
        asset_id,
        script_root,
        diversifier,
    };

    let retired_era_note_root = parse_rpo(
        req_field(&map, "retired_era_note_root")?,
        "retired_era_note_root",
    )?;
    let note_merkle_path =
        parse_rpo_list(req_field(&map, "note_merkle_path")?, "note_merkle_path")?;
    let retired_nullifier_root = parse_rpo(
        req_field(&map, "retired_nullifier_root")?,
        "retired_nullifier_root",
    )?;
    let gap_low = parse_u64_pair(req_field(&map, "gap_low")?, "gap_low")?;
    let gap_next = parse_u64_pair(req_field(&map, "gap_next")?, "gap_next")?;
    let gap_position = req_field(&map, "gap_position")?
        .parse::<u64>()
        .map_err(|_| "invalid `gap_position` u64".to_owned())?;
    let gap_siblings = parse_rpo_list(req_field(&map, "gap_siblings")?, "gap_siblings")?;

    let recipient_str = recipient_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            map.get("recipient")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
        });
    let recipient = match recipient_str {
        Some(uri) => Some(address_from_uri(uri).ok_or_else(|| {
            format!(
                "invalid shielded `recipient` URI `{}`",
                sanitize_terminal_text(uri)
            )
        })?),
        None => None,
    };
    let memo = match memo_override.filter(|s| !s.is_empty()) {
        Some(m) => m.as_bytes().to_vec(),
        None => map
            .get("memo")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default(),
    };

    Ok(EraMigrationRevivalRequest {
        old_note,
        retired_global_position,
        active_era,
        retired_era_note_root,
        note_merkle_path,
        retired_nullifier_root,
        gap_witness: NullifierGapWitness {
            low: gap_low,
            next: gap_next,
            position: gap_position,
            siblings: gap_siblings,
        },
        recipient,
        memo,
    })
}

fn parse_sunset_trigger(raw: &str) -> Result<SunsetTrigger, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "cryptographic_sunset" | "cryptographic-sunset" => {
            Ok(SunsetTrigger::CryptographicSunset)
        }
        "2" | "user_suite03_exit" | "user-suite03-exit" | "suite03" => {
            Ok(SunsetTrigger::UserSuite03Exit)
        }
        "3" | "emergency_turnstile_freeze" | "emergency-turnstile-freeze" | "freeze" => {
            Ok(SunsetTrigger::EmergencyTurnstileFreeze)
        }
        other => Err(format!(
            "unknown sunset `trigger` `{}`",
            sanitize_terminal_text(other)
        )),
    }
}

fn parse_transparent_address(raw: &str) -> Result<Address, String> {
    if let Some(a) = xcr_crypto::parse_payable_address(raw.trim()) {
        return Ok(a);
    }
    if let Some(bytes) = xcr_sdk::hex_decode_array::<32>(raw.trim()) {
        return Ok(Address::from_bytes(bytes));
    }
    Err(format!(
        "invalid transparent recipient `{}` (expected `address:...` or 64-hex)",
        sanitize_terminal_text(raw)
    ))
}

/// Parses a Suite `0x03` [`EmergencyPoolExitRequest`] from a key=value manifest file with
/// optional CLI overrides (matching `xcr-cli emergency-exit-pool`, `[S5-E1]`).
pub fn parse_emergency_exit_request_text(
    text: &str,
    position_override: Option<u64>,
    amount_override_xcr: Option<&str>,
    recipient_override: Option<&str>,
) -> Result<EmergencyPoolExitRequest, String> {
    let map = parse_kv_file(text)?;

    let parse_rpo = |hex: &str, label: &str| {
        let bytes = xcr_sdk::hex_decode_array::<32>(hex.trim())
            .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
        digest_from_bytes(&bytes)
            .ok_or_else(|| format!("{label} is not a canonical Goldilocks RPO digest"))
    };
    let parse_r3 = |hex: &str, label: &str| {
        let bytes = xcr_sdk::hex_decode_array::<24>(hex.trim())
            .ok_or_else(|| format!("{label} must be 48 hex characters (3 Goldilocks limbs)"))?;
        let mut padded = [0u8; 32];
        padded[..24].copy_from_slice(&bytes);
        let d = digest_from_bytes(&padded)
            .ok_or_else(|| format!("{label} is not a canonical 3-limb Goldilocks tuple"))?;
        Ok::<_, String>([d[0], d[1], d[2]])
    };
    let parse_shake384 = |hex: &str, label: &str| {
        xcr_sdk::hex_decode_array::<48>(hex.trim())
            .ok_or_else(|| format!("{label} must be 96 hex characters (48-byte SHAKE256-384)"))
    };

    let trigger = parse_sunset_trigger(req_field(&map, "trigger")?)?;
    let sunset_epoch = req_field(&map, "sunset_epoch")?
        .parse::<u64>()
        .map_err(|_| "invalid `sunset_epoch` u64".to_owned())?;
    let frozen_pool_balance = req_field(&map, "frozen_pool_balance")?
        .parse::<u128>()
        .map_err(|_| "invalid `frozen_pool_balance` u128 (bits)".to_owned())?;
    let frozen_total_notes = req_field(&map, "frozen_total_notes")?
        .parse::<u64>()
        .map_err(|_| "invalid `frozen_total_notes` u64".to_owned())?;
    let frozen_rpo_root = parse_rpo(req_field(&map, "frozen_rpo_root")?, "frozen_rpo_root")?;
    let frozen_backup_root =
        parse_shake384(req_field(&map, "frozen_backup_root")?, "frozen_backup_root")?;

    let global_position = match position_override {
        Some(pos) => pos,
        None => req_field(&map, "global_position")?
            .parse::<u64>()
            .map_err(|_| "invalid `global_position` u64".to_owned())?,
    };
    let note_value = match amount_override_xcr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let amt = xcr_sdk::parse_decimal_xcr(raw)
                .ok_or_else(|| "invalid --amount decimal XCR value".to_owned())?;
            u64::try_from(amt.bits())
                .map_err(|_| "--amount exceeds shielded note u64 bit limit".to_owned())?
        }
        None => req_field(&map, "note_value")?
            .parse::<u64>()
            .map_err(|_| "invalid `note_value` u64 (bits)".to_owned())?,
    };
    let asset_id = match map.get("asset_id").map(String::as_str) {
        Some(h) if !h.is_empty() => Hash32::from_bytes(
            xcr_sdk::hex_decode_array::<32>(h)
                .ok_or_else(|| "`asset_id` must be 64 hex characters".to_owned())?,
        ),
        _ => Hash32::ZERO,
    };
    let recipient_raw = match recipient_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => r,
        None => req_field(&map, "recipient")?,
    };
    let recipient = parse_transparent_address(recipient_raw)?;
    let fee_bits = match map.get("fee_bits").map(String::as_str) {
        Some(s) if !s.is_empty() => s
            .parse::<u128>()
            .map_err(|_| "invalid `fee_bits` u128".to_owned())?,
        _ => MIN_BASE_FEE_BITS,
    };

    let opening_kind = map
        .get("opening_kind")
        .map(String::as_str)
        .unwrap_or("suite03_backup_root")
        .trim()
        .to_ascii_lowercase();
    let opening = match opening_kind.as_str() {
        "suite03_backup_root" | "backup_root" | "1" => {
            let backup_salt = xcr_sdk::hex_decode_array::<32>(req_field(&map, "backup_salt")?)
                .ok_or_else(|| "`backup_salt` must be 64 hex characters".to_owned())?;
            let backup_merkle_path = req_field(&map, "backup_merkle_path")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| parse_shake384(h, "backup_merkle_path"))
                .collect::<Result<Vec<_>, String>>()?;
            EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path,
            }
        }
        "transparent_rpo" | "transparent_rpo_sunset" | "2" => {
            let ak_rpo = parse_rpo(req_field(&map, "ak_rpo")?, "ak_rpo")?;
            let nkc_rpo = parse_rpo(req_field(&map, "nkc_rpo")?, "nkc_rpo")?;
            let nk_rpo = match map.get("nk_rpo") {
                Some(v) => parse_rpo(v, "nk_rpo")?,
                None => parse_rpo(&"00".repeat(32), "nk_rpo")?,
            };
            let r_rpo = parse_r3(req_field(&map, "r_rpo")?, "r_rpo")?;
            let diversifier = match map.get("diversifier") {
                Some(v) => xcr_sdk::hex_decode_array::<16>(v.trim())
                    .ok_or_else(|| "`diversifier` must be 32 hex chars".to_owned())?,
                None => [0u8; 16],
            };
            let ask_auth_proof = match map.get("ask_auth_proof") {
                Some(v) if !v.trim().is_empty() => xcr_sdk::hex_decode(v.trim())
                    .ok_or_else(|| "`ask_auth_proof` must be valid hex".to_owned())?,
                _ => Vec::new(),
            };
            let spend_nullifier_rpo = parse_rpo(
                req_field(&map, "spend_nullifier_rpo")?,
                "spend_nullifier_rpo",
            )?;
            let note_merkle_path = req_field(&map, "note_merkle_path")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| parse_rpo(h, "note_merkle_path"))
                .collect::<Result<Vec<_>, String>>()?;
            EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo,
                nkc_rpo,
                nk_rpo,
                r_rpo,
                diversifier,
                note_merkle_path,
                spend_nullifier_rpo,
                ask_auth_proof,
            }
        }
        other => {
            return Err(format!(
                "unknown `opening_kind` `{}`",
                sanitize_terminal_text(other)
            ));
        }
    };
    let frozen_rpo_era = match map.get("frozen_rpo_era") {
        Some(v) => v
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid `frozen_rpo_era` `{}`", sanitize_terminal_text(v)))?,
        None => 0,
    };

    Ok(EmergencyPoolExitRequest {
        sunset: TurnstileSunsetCondition {
            trigger,
            sunset_epoch,
            frozen_pool_balance,
            frozen_total_notes,
            frozen_rpo_era,
            frozen_rpo_root,
            frozen_backup_root,
        },
        global_position,
        note_value,
        asset_id,
        recipient,
        fee: Amount::from_bits(fee_bits),
        opening,
    })
}

// ============================================================================================== //
// `IFR-15`: Atomic Swaps & 2-of-3 P2P Fiat Escrow (`xcr_wallet::{atomic_swaps, fiat_escrow}`)    //
// ============================================================================================== //

/// Decodes a 66-hex self-tagged public key (`scheme_byte (1B) || merkle_root (32B)`).
pub fn parse_tagged_pubkey_hex(raw: &str, label: &str) -> Result<PublicKey, String> {
    let bytes = xcr_sdk::hex_decode(raw.trim()).ok_or_else(|| {
        format!("{label} must be 66 hex characters (1-byte scheme + 32-byte key)")
    })?;
    if bytes.len() != 33 {
        return Err(format!(
            "{label} must be 66 hex characters (33 bytes), got {} bytes",
            bytes.len()
        ));
    }
    let scheme = SignatureScheme::from_u8(bytes[0]).ok_or_else(|| {
        format!(
            "{label} contains unknown signature scheme 0x{:02x}",
            bytes[0]
        )
    })?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Ok(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

/// Validates mediator public key presence for `fiat_escrow_lock`: Mainnet strictly requires an
/// explicit quantum-safe mediator public key (`C-29b`).
pub fn resolve_mediator_pubkey_for_network(
    network: NetworkProfile,
    mediator_hex: Option<&str>,
) -> Result<Option<PublicKey>, String> {
    match mediator_hex.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            if network == NetworkProfile::Mainnet {
                return Err(
                    "Mainnet fiat-escrow-lock requires an explicit quantum-safe `--mediator <66-hex>` (the Testnet demo mediator is disabled on Mainnet)."
                        .to_owned(),
                );
            }
            Ok(None)
        }
        Some(hex) => parse_tagged_pubkey_hex(hex, "--mediator").map(Some),
    }
}

/// Persists a fresh HTLC secret & expectation owner-only, then posts a cross-chain atomic swap
/// offer (`IFR-15`), delegating 100% to [`xcr_wallet::atomic_swaps::post_cross_chain_offer`].
pub fn post_swap_offer(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    xcr_amount: &str,
    counter_asset: &str,
    counter_amount: &str,
    timelock_secs: u64,
) -> Result<String, String> {
    if counter_asset.chars().any(is_unsafe_terminal_char)
        || counter_amount.chars().any(is_unsafe_terminal_char)
    {
        return Err("Swap offer fields cannot contain control or BiDi characters.".to_owned());
    }
    let wallet = require_spending_wallet(layout, pin)?;
    let xcr = xcr_sdk::parse_decimal_xcr(xcr_amount)
        .ok_or_else(|| "Could not read XCR swap amount (e.g. 25.0).".to_owned())?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    // `[HIGH-2]` + `[S6 #1]` + `[S6 #10]` + `[HI-30]`: Register non-decoy wallet binding
    // explicitly for `network` and route decoy sessions into `SidecarScope::for_role`'s isolated
    // `temp_dir()` scratch dir (zero primary state touched, zero decoy-only refusal oracle).
    let (secret, res) = svc.run_legacy_cli(|| -> Result<_, String> {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        let state_dir = crate::profiles::profile_state_dir_for_role(
            layout,
            wallet.path(),
            seed.as_bytes(),
            role,
        )?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_wallet::atomic_swaps::post_cross_chain_offer(
            &state_dir,
            seed.as_bytes(),
            xcr,
            counter_asset.trim(),
            counter_amount.trim(),
            timelock_secs,
            addr,
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
    })?;
    let resp = res.map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        } => Ok(format!(
            "Swap offer posted ({}): offer_id={} hashlock={} (secret durably saved owner-only).",
            sanitize_terminal_text(&message),
            contract_id.to_hex(),
            secret.hashlock.to_hex()
        )),
        NodeRpcResponse::ContractPending { .. } => Ok(format!(
            "Swap offer queued — hashlock={} (secret durably saved owner-only).",
            secret.hashlock.to_hex()
        )),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Swap offer refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node posting swap offer.".to_owned()),
    }
}

/// Accepts an active on-chain atomic swap offer (`NodeRpcRequest::AcceptSwapOffer`, RPC tag 217,
/// `IFR-15`), delegating 100% to [`xcr_wallet::atomic_swaps::cli_accept_swap_offer`].
pub fn accept_swap_offer(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    offer_id_hex: &str,
) -> Result<String, String> {
    let svc = WalletSessionService::for_layout(layout);
    let _session = svc.unlock(pin)?;
    let wallet = require_spending_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::atomic_swaps::cli_accept_swap_offer(&wallet, offer_id_hex.trim(), addr)
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            message,
            ..
        } => Ok(format!(
            "Swap offer accepted ({}): offer_id={} escrow={}",
            sanitize_terminal_text(&message),
            contract_id.to_hex(),
            crate::ops::format_exact_xcr(amount)
        )),
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Swap offer acceptance queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Accept swap offer refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node accepting swap offer.".to_owned()),
    }
}

/// Cancels an active on-chain atomic swap offer as its maker (`NodeRpcRequest::CancelSwapOffer`,
/// RPC tag 218, `IFR-15`), delegating 100% to [`xcr_wallet::atomic_swaps::cli_cancel_swap_offer`].
pub fn cancel_swap_offer(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    offer_id_hex: &str,
) -> Result<String, String> {
    let svc = WalletSessionService::for_layout(layout);
    let _session = svc.unlock(pin)?;
    let wallet = require_spending_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::atomic_swaps::cli_cancel_swap_offer(&wallet, offer_id_hex.trim(), addr)
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            message,
            ..
        } => Ok(format!(
            "Swap offer cancelled ({}): offer_id={} refunded={}",
            sanitize_terminal_text(&message),
            contract_id.to_hex(),
            crate::ops::format_exact_xcr(amount)
        )),
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Swap offer cancellation queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Cancel swap offer refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node cancelling swap offer.".to_owned()),
    }
}

/// Seller: locks `trade_xcr + bond_xcr` in a 2-of-3 CredScript fiat escrow vault (`IFR-15`,
/// `C-29b`), returning `(escrow, ticket_uri, receipt_summary)`.
pub fn fiat_escrow_lock(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    buyer_pubkey_hex: &str,
    trade_xcr_str: &str,
    bond_xcr_str: Option<&str>,
    mediator_pubkey_hex: Option<&str>,
    fiat_label: &str,
) -> Result<(LocalFiatEscrow, String, String), String> {
    fiat_escrow_lock_with_buyer_address(
        layout,
        pin,
        buyer_pubkey_hex,
        None,
        trade_xcr_str,
        bond_xcr_str,
        mediator_pubkey_hex,
        fiat_label,
    )
}

/// Seller: locks `trade_xcr + bond_xcr` in a 2-of-3 CredScript fiat escrow vault preserving an
/// explicit canonical `buyer_address` when the buyer uses a rotated `SLH-DSA-256s` or
/// `HybridMlDsa87` account (`IFR-15`, `C-29b`, `CR-21`), returning `(escrow, ticket_uri,
/// receipt_summary)`.
#[allow(clippy::too_many_arguments)]
pub fn fiat_escrow_lock_with_buyer_address(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    buyer_pubkey_hex: &str,
    buyer_address_raw: Option<&str>,
    trade_xcr_str: &str,
    bond_xcr_str: Option<&str>,
    mediator_pubkey_hex: Option<&str>,
    fiat_label: &str,
) -> Result<(LocalFiatEscrow, String, String), String> {
    if fiat_label.chars().any(is_unsafe_terminal_char) {
        return Err("Fiat label cannot contain control or BiDi characters.".to_owned());
    }
    let network = layout.network_profile();
    let buyer_pk = parse_tagged_pubkey_hex(buyer_pubkey_hex, "buyer pubkey")?;
    let buyer_address = match buyer_address_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if raw.chars().any(is_unsafe_terminal_char) {
                return Err("Buyer address cannot contain control or BiDi characters.".to_owned());
            }
            Some(parse_transparent_address(raw)?)
        }
        None => None,
    };
    if buyer_address.is_some_and(|addr| {
        addr != buyer_pk.to_address() && !buyer_pk.scheme.is_quantum_safe_account()
    }) {
        return Err(
            "Explicit rotated buyer address requires a quantum-safe buyer public key (Hybrid ML-DSA-87 or SLH-DSA-256s)."
                .to_owned(),
        );
    }
    let mediator_pk = resolve_mediator_pubkey_for_network(network, mediator_pubkey_hex)?;
    let trade_xcr = xcr_sdk::parse_decimal_xcr(trade_xcr_str)
        .ok_or_else(|| "Could not read trade XCR amount.".to_owned())?;
    let bond_xcr = match bond_xcr_str.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => xcr_sdk::parse_decimal_xcr(raw)
            .ok_or_else(|| "Could not read seller bond XCR amount.".to_owned())?,
        None => Amount::ZERO,
    };
    let label = if fiat_label.trim().is_empty() {
        "FIAT"
    } else {
        fiat_label.trim()
    };
    let wallet = require_spending_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let (escrow, resp) = svc.run_legacy_cli(|| -> Result<_, String> {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_wallet::fiat_escrow::lock_fiat_escrow_with_mediator_and_buyer_address(
            seed.as_bytes(),
            buyer_pk,
            buyer_address,
            mediator_pk,
            trade_xcr,
            bond_xcr,
            label,
            addr,
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
    })?;
    let ticket = xcr_wallet::fiat_escrow::encode_fiat_escrow_ticket(&escrow);
    let summary = match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        } => format!(
            "Fiat escrow locked ({}): vault_id={}",
            sanitize_terminal_text(&message),
            contract_id.to_hex()
        ),
        NodeRpcResponse::ContractPending { .. } => {
            format!("Fiat escrow queued: vault_id={}", escrow.vault_id.to_hex())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => {
            return Err(format!(
                "Fiat escrow lock refused: {}",
                sanitize_terminal_text(&message)
            ));
        }
        _ => return Err("Unexpected reply from node locking fiat escrow.".to_owned()),
    };
    Ok((escrow, ticket, summary))
}

/// Validates and decodes an `xcrfiat1_...` escrow ticket for the active network (`IFR-15`, `C-29b`).
pub fn fiat_escrow_inspect(layout: &Layout, ticket: &str) -> Result<LocalFiatEscrow, String> {
    xcr_wallet::fiat_escrow::decode_fiat_escrow_ticket_for_network(
        ticket.trim(),
        layout.network_profile(),
    )
    .ok_or_else(|| {
        "Rejected fiat escrow ticket: malformed, duplicate parties, invalid script hash, or non-PQ/demo mediator on Mainnet."
            .to_owned()
    })
}

/// Buyer: signs the canonical happy-path payout for a validated `xcrfiat1_...` escrow ticket
/// (`IFR-15`), returning `(vault_id, buyer_cosig_hex)`.
pub fn fiat_escrow_buyer_sign(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    ticket: &str,
) -> Result<(Hash32, String), String> {
    let escrow = fiat_escrow_inspect(layout, ticket)?;
    let wallet = require_spending_wallet(layout, pin)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let sig_hex = svc.run_legacy_cli(|| -> Result<_, String> {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_wallet::fiat_escrow::buyer_sign_fiat_sent(seed.as_bytes(), &escrow)
            .map_err(sanitize_terminal_text)
    })?;
    Ok((escrow.vault_id, sig_hex))
}

/// Seller: verifies `buyer_cosig_hex`, co-signs, releases the 2-of-3 CredScript vault, and records
/// the buyer reputation endorsement (`IFR-15`).
pub fn fiat_escrow_release(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    ticket: &str,
    buyer_cosig_hex: &str,
) -> Result<String, String> {
    let escrow = fiat_escrow_inspect(layout, ticket)?;
    let wallet = require_spending_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let resp = svc.run_legacy_cli(|| -> Result<_, String> {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_wallet::fiat_escrow::seller_release_fiat_escrow(
            seed.as_bytes(),
            &escrow,
            buyer_cosig_hex.trim(),
            addr,
        )
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
    })?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            message,
            ..
        } => Ok(format!(
            "Fiat escrow released ({}): vault_id={} settled={}",
            sanitize_terminal_text(&message),
            contract_id.to_hex(),
            crate::ops::format_exact_xcr(amount)
        )),
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Fiat escrow release queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Fiat escrow release refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node releasing fiat escrow.".to_owned()),
    }
}

// ============================================================================================== //
// `OFFLINE.md`: Offline Allowances & Relayed Payments (`xcr_wallet::offline`)                    //
// ============================================================================================== //

fn run_offline_action_for_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    require_online: bool,
    action: OfflineAction,
) -> Result<(String, OfflineView), String> {
    let wallet = require_spending_wallet(layout, pin)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let node_addr = if require_online {
        xcr_console_node::local_rpc(layout)?
    } else {
        xcr_console_node::local_rpc(layout).unwrap_or(OFFLINE_DUMMY_NODE)
    };
    let net_label = offline_network_label(network);
    // `[HIGH-2]` + `[HIGH-3]` + `[S6 #1]` + `[S6 #10]` + `[HI-30]`: Scope `cli_network()` to
    // `network`, register non-decoy `.accountbinding` explicitly, and route decoy sessions into
    // `SidecarScope::for_role`'s isolated scratch state dir so primary `wallets/state/<slug>` is
    // never read or written while avoiding any decoy-only oracle refusal.
    svc.run_legacy_cli(|| {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        let state_dir = crate::profiles::profile_state_dir_for_role(
            layout,
            wallet.path(),
            seed.as_bytes(),
            role,
        )?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        let mut ctx = OfflineCtx {
            seed: Some(*seed.as_bytes()),
            node: node_addr,
            dir: &state_dir,
            network: net_label,
            now_unix: now_unix(),
        };
        let mut view = OfflineView::default();
        let res = offline::run(action, &ctx, &mut view);
        if let Some(ref mut s) = ctx.seed {
            xcr_secrets::zeroize_bytes(s);
        }
        res.map(|msg| (sanitize_terminal_text(&msg), view))
            .map_err(|e| sanitize_terminal_text(&e))
    })
}

/// Sets XCR aside into an on-chain offline allowance usable for `days` (`1`, `3`, `7`, or `30`;
/// `OFFLINE.md`).
pub fn offline_set_aside(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    amount_xcr: &str,
    days: u64,
) -> Result<(String, OfflineView), String> {
    let amount = xcr_sdk::parse_decimal_xcr(amount_xcr)
        .ok_or_else(|| "Could not read offline allowance amount (e.g. 10.0).".to_owned())?;
    run_offline_action_for_wallet(layout, pin, true, OfflineAction::SetAside { amount, days })
}

/// Signs an offline payment (`xcroffline1_...`) against an existing local allowance with zero
/// network required (`OFFLINE.md`).
pub fn offline_pay(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount_xcr: &str,
) -> Result<(String, OfflineView), String> {
    if to.chars().any(is_unsafe_terminal_char) {
        return Err("Recipient cannot contain control or BiDi characters.".to_owned());
    }
    let amount = xcr_sdk::parse_decimal_xcr(amount_xcr)
        .ok_or_else(|| "Could not read offline payment amount (e.g. 2.50).".to_owned())?;
    run_offline_action_for_wallet(
        layout,
        pin,
        false,
        OfflineAction::MakePayment {
            to: to.trim().to_owned(),
            amount,
        },
    )
}

/// Verifies and accepts an incoming `xcroffline1_...` payment offline (and submits immediately
/// when the local node is online; `OFFLINE.md`).
pub fn offline_accept(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    code: &str,
) -> Result<(String, OfflineView), String> {
    let text = code.trim().to_owned();
    if text.is_empty() {
        return Err("Provide an `xcroffline1_...` offline payment code.".to_owned());
    }
    let wallet = require_spending_wallet(layout, pin)?;
    let svc = WalletSessionService::for_layout(layout);
    let network = svc.network();
    let node_addr = xcr_console_node::local_rpc(layout).unwrap_or(OFFLINE_DUMMY_NODE);
    let net_label = offline_network_label(network);
    // `[HIGH-2]` + `[HIGH-3]` + `[S6 #1]` + `[S6 #10]` + `[HI-30]`: Scope `cli_network()`,
    // register non-decoy rotated account binding explicitly, and route decoy sessions into
    // `SidecarScope::for_role`'s isolated scratch state directory.
    svc.run_legacy_cli(|| {
        let (seed, role) = xcr_wallet::load_wallet_seed_with_role_zeroizing(&wallet)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        let state_dir = crate::profiles::profile_state_dir_for_role(
            layout,
            wallet.path(),
            seed.as_bytes(),
            role,
        )?;
        if !role.is_decoy() {
            xcr_wallet::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wallet.path().to_path_buf(),
                network,
            );
        }
        let mut ctx = OfflineCtx {
            seed: Some(*seed.as_bytes()),
            node: node_addr,
            dir: &state_dir,
            network: net_label,
            now_unix: now_unix(),
        };
        let mut view = OfflineView::default();
        let res = offline::run(OfflineAction::ReadIncoming { text }, &ctx, &mut view)
            .and_then(|_| offline::run(OfflineAction::AcceptIncoming, &ctx, &mut view));
        if let Some(ref mut s) = ctx.seed {
            xcr_secrets::zeroize_bytes(s);
        }
        res.map(|msg| (sanitize_terminal_text(&msg), view))
            .map_err(|e| sanitize_terminal_text(&e))
    })
}

/// Loads local offline allowances, received offline payments, and relay outbox with zero network
/// required (`OFFLINE.md`).
pub fn offline_list(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<OfflineView, String> {
    let (_, view) = run_offline_action_for_wallet(layout, pin, false, OfflineAction::Load)?;
    Ok(view)
}

/// Syncs offline allowances, claims received offline payments, and flushes due relay outbox items
/// against the local node (`OFFLINE.md`).
pub fn offline_refresh(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, OfflineView), String> {
    run_offline_action_for_wallet(layout, pin, true, OfflineAction::Refresh)
}

/// Signs a complete relayed payment (`xcrrelay1_...`) offline so another device or gateway can
/// forward it without being able to alter it (`OFFLINE.md`).
pub fn offline_relay_sign(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount_xcr: &str,
) -> Result<(String, OfflineView), String> {
    if to.chars().any(is_unsafe_terminal_char) {
        return Err("Recipient cannot contain control or BiDi characters.".to_owned());
    }
    let amount = xcr_sdk::parse_decimal_xcr(amount_xcr)
        .ok_or_else(|| "Could not read relayed payment amount (e.g. 5.0).".to_owned())?;
    run_offline_action_for_wallet(
        layout,
        pin,
        false,
        OfflineAction::SignForRelay {
            to: to.trim().to_owned(),
            amount,
        },
    )
}

/// Verifies and submits a complete signed `xcrrelay1_...` or `xcroffline1_...` payment to the
/// local node without requiring any wallet or passphrase (`OFFLINE.md`).
pub fn offline_relay_submit(layout: &Layout, code: &str) -> Result<String, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    // `[HIGH-3]`: Scope `cli_network()` to `layout.network_profile()` so Testnet/Devnet relayed
    // codes verify against the active ChainDomain instead of defaulting to Mainnet.
    let (parsed, outcome) =
        WalletSessionService::run_legacy_cli_for_network(layout.network_profile(), || {
            let parsed =
                offline::read_relay_code(code.trim()).map_err(|e| sanitize_terminal_text(&e))?;
            let outcome = offline::submit_relay(addr, &parsed, Duration::from_secs(8));
            Ok::<_, String>((parsed, outcome))
        })?;
    match outcome {
        offline::RelayOutcome::Accepted { tx_id, message } => Ok(format!(
            "Relayed payment accepted: {} (tx_id={}, {})",
            sanitize_terminal_text(&parsed.summary),
            tx_id.to_hex(),
            sanitize_terminal_text(&message)
        )),
        offline::RelayOutcome::AlreadySettled { tx_id } => Ok(format!(
            "Relayed payment already settled on-chain (tx_id={}).",
            tx_id.to_hex()
        )),
        offline::RelayOutcome::Held { tx_id } => Ok(format!(
            "Offline payment accepted and held until allowance closes (tx_id={}).",
            tx_id.to_hex()
        )),
        offline::RelayOutcome::Pending { tx_id } => Ok(format!(
            "Relayed payment queued — settles next epoch (tx_id={}).",
            tx_id.to_hex()
        )),
        offline::RelayOutcome::Refused { message, .. } => Err(format!(
            "Relayed payment refused: {}",
            sanitize_terminal_text(&message)
        )),
        offline::RelayOutcome::Unreachable { .. } => {
            Err("Could not reach local node to submit relayed payment.".to_owned())
        }
        offline::RelayOutcome::NoAnswer { .. } => {
            Err("Node returned an unreadable reply for relayed payment.".to_owned())
        }
    }
}

// ============================================================================================== //
// `UPGRADES.md §12`: Constitutional Holder Consent (`xcr_wallet::polls`)                         //
// ============================================================================================== //

/// Constructs and PQ-128 STARK-proves a constitutional holder-consent signal for `version`
/// (`yes` or `no`, `UPGRADES.md §12`), delegating 100% to [`xcr_wallet::ShieldedPoolEngine::build_holder_signal`].
pub fn build_holder_signal(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    version: u16,
    choice: &str,
    note_position: Option<u64>,
    spent_raw_pool_nullifiers: &[[u8; 32]],
) -> Result<BuiltHolderSignal, String> {
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let pool_engine = session.pool_engine();
    let choice_owned = choice.trim().to_owned();
    let nullifiers = spent_raw_pool_nullifiers.to_vec();
    // Run PQ-128 STARK proving on a 16 MiB stack thread so Windows' 1 MiB main stack never overflows.
    std::thread::Builder::new()
        .name("xcr-holder-signal-prover".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            pool_engine
                .build_holder_signal(version, &choice_owned, note_position, &nullifiers, addr)
                .map_err(|e| sanitize_terminal_text(&e.to_string()))
        })
        .map_err(|e| format!("Could not spawn STARK prover thread: {e}"))?
        .join()
        .map_err(|_| "Holder-signal prover thread aborted unexpectedly.".to_owned())?
}

/// Submits a sealed constitutional holder-consent signal (`NodeRpcRequest::SubmitHolderSignal`,
/// RPC tag `219`, `UPGRADES.md §12`), delegating 100% to [`xcr_wallet::polls::cli_submit_holder_signal`].
pub fn submit_holder_signal(layout: &Layout, signal_bytes: Vec<u8>) -> Result<String, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    let resp = xcr_wallet::polls::cli_submit_holder_signal(signal_bytes, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        } => Ok(format!(
            "Holder-consent signal accepted ({}): proposal_id={}",
            sanitize_terminal_text(&message),
            contract_id.to_hex()
        )),
        NodeRpcResponse::ContractPending { .. } => {
            Ok("Holder-consent signal queued — settles next epoch.".to_owned())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::Error(message) => Err(format!(
            "Holder-consent signal refused: {}",
            sanitize_terminal_text(&message)
        )),
        _ => Err("Unexpected reply from node submitting holder-consent signal.".to_owned()),
    }
}

/// Constitutional holder-consent tally summary returned by [`holder_tally`] (RPC tag `220`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderTallySummary {
    pub found: bool,
    pub proposal_id: Hash32,
    pub version: u16,
    pub yes_weight: u128,
    pub no_weight: u128,
    pub pool_value_at_snapshot: u128,
    pub transparent_yes_weight: u128,
    pub transparent_no_weight: u128,
    pub snapshot_transparent_supply: Option<u128>,
    pub signal_count: u64,
    pub refuses: bool,
}

/// Queries the constitutional holder-consent tally for either an explicit `proposal_id` or a
/// protocol `version` (`NodeRpcRequest::GetHolderTally`, RPC tag `220`, `UPGRADES.md §12`).
pub fn holder_tally(
    layout: &Layout,
    version: Option<u16>,
    proposal_id: Option<Hash32>,
) -> Result<HolderTallySummary, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    let resp = match (proposal_id, version) {
        (Some(pid), _) => xcr_wallet::polls::cli_get_holder_tally(pid, addr),
        (None, Some(v)) => xcr_wallet::polls::cli_get_holder_tally_for_version(v, addr),
        (None, None) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "provide either a protocol version or a 64-hex proposal_id",
        )),
    }
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        NodeRpcResponse::HolderTally {
            found,
            proposal_id,
            version,
            yes_weight,
            no_weight,
            pool_value_at_snapshot,
            transparent_yes_weight,
            transparent_no_weight,
            snapshot_transparent_supply,
            signal_count,
            refuses,
        } => Ok(HolderTallySummary {
            found,
            proposal_id,
            version,
            yes_weight,
            no_weight,
            pool_value_at_snapshot,
            transparent_yes_weight,
            transparent_no_weight,
            snapshot_transparent_supply,
            signal_count,
            refuses,
        }),
        NodeRpcResponse::Error(msg) => Err(sanitize_terminal_text(&msg)),
        _ => Err("Unexpected reply from node querying holder-consent tally.".to_owned()),
    }
}

// ============================================================================================== //
// Stage-2 Node RPCs (`235–240`, delegating 100% to `xcr_wallet::node_rpc`)                       //
// ============================================================================================== //

/// Queries the active epoch's elastic fee-market lane floors (`GetFeeMarket`, RPC tag `237`).
pub fn get_fee_market(layout: &Layout) -> Result<FeeMarketSnapshot, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    xcr_wallet::node_rpc::cli_get_fee_market(addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Queries the sealed work-per-credit EMA rate and latest epoch totals (`GetWorkCreditRate`,
/// RPC tag `235`).
pub fn get_work_credit_rate(layout: &Layout) -> Result<WorkCreditRateSnapshot, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    xcr_wallet::node_rpc::cli_get_work_credit_rate(addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Queries the active epoch's versioned cryptographic state commitment envelope
/// (`GetStateCommitment`, RPC tag `236`).
pub fn get_state_commitment(layout: &Layout) -> Result<StateCommitmentSnapshot, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    xcr_wallet::node_rpc::cli_get_state_commitment(addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Queries signed transport locator records for `node` (or all known peers when `None`;
/// `GetTransportLocators`, RPC tag `238`).
pub fn get_transport_locators(
    layout: &Layout,
    node_filter: Option<&str>,
) -> Result<Vec<Vec<u8>>, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
    let filter_addr = match node_filter.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(parse_transparent_address(raw)?),
    };
    xcr_wallet::node_rpc::cli_get_transport_locators(filter_addr, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Submits an admin-authenticated cross-zone locality bridge commitment
/// (`SubmitLocalityBridgeCommit`, RPC tag `239`, authenticated via `layout.node_dir()/admin.cookie`
/// matching `send_local_shutdown_rpc`, `HI-35`).
#[allow(clippy::too_many_arguments)]
pub fn submit_locality_bridge_commit(
    layout: &Layout,
    source_zone_id: u32,
    target_zone_id: u32,
    source_epoch: u64,
    burned_xcr: &str,
    claimable_xcr: Option<&str>,
    state_root_hex: &str,
    locator_bytes: Vec<u8>,
) -> Result<LocalityBridgeStatusSnapshot, String> {
    let burned = xcr_sdk::parse_decimal_xcr(burned_xcr)
        .ok_or_else(|| "Could not read burned XCR amount.".to_owned())?;
    let claimable = match claimable_xcr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => xcr_sdk::parse_decimal_xcr(raw)
            .ok_or_else(|| "Could not read claimable XCR amount.".to_owned())?,
        None => burned,
    };
    let root_arr = xcr_sdk::hex_decode_array::<32>(state_root_hex.trim())
        .ok_or_else(|| "state_root must be 64 hex characters.".to_owned())?;
    let addr = xcr_console_node::local_rpc(layout)?;
    if !addr.ip().to_canonical().is_loopback() {
        return Err(
            "Refusing to send admin.cookie to a non-loopback node RPC endpoint.".to_owned(),
        );
    }
    let node_dir = layout.node_dir();
    let token = xcr_secrets::read_admin_token_zeroizing(&node_dir)
        .or_else(|| xcr_sdk::admin_cookie::resolve_admin_token_zeroizing(addr))
        .ok_or_else(|| {
            format!(
                "Missing owner-only admin.cookie in {} (or XCR_ADMIN_COOKIE).",
                sanitize_terminal_text(&node_dir.display().to_string())
            )
        })?;
    let req = NodeRpcRequest::WithAdminToken {
        token: *token.as_bytes(),
        inner: Box::new(NodeRpcRequest::SubmitLocalityBridgeCommit {
            source_zone_id,
            target_zone_id,
            source_epoch: EpochId(source_epoch),
            burned_on_source: burned,
            claimable_on_target: claimable,
            stark_state_root: Hash32::from_bytes(root_arr),
            target_locator_bytes: locator_bytes,
        }),
    };
    match WalletSessionService::rpc_call_bounded(addr, &req, Duration::from_secs(8))
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?
    {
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
        NodeRpcResponse::Error(msg) => Err(sanitize_terminal_text(&msg)),
        other => Err(format!(
            "Unexpected SubmitLocalityBridgeCommit reply: {}",
            sanitize_terminal_text(&format!("{other:?}"))
        )),
    }
}

/// Queries delivery status of a cross-zone locality bridge commitment by its 64-hex `nullifier`
/// (`GetLocalityBridgeStatus`, RPC tag `240`).
pub fn get_locality_bridge_status(
    layout: &Layout,
    nullifier_hex: &str,
) -> Result<LocalityBridgeStatusSnapshot, String> {
    let nf_arr = xcr_sdk::hex_decode_array::<32>(nullifier_hex.trim())
        .ok_or_else(|| "nullifier must be 64 hex characters.".to_owned())?;
    let addr = xcr_console_node::local_rpc(layout)?;
    xcr_wallet::node_rpc::cli_get_locality_bridge_status(Hash32::from_bytes(nf_arr), addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use xcr_console_node::TempLayout;
    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

    use crate::ops::{create_profile_wallet, create_wallet};
    use crate::profiles::switch_wallet_profile;

    #[test]
    fn fiat_escrow_mainnet_requires_explicit_mediator_and_roundtrips_inspect_and_buyer_sign() {
        let tmp = TempLayout::new("protocols-fiat-escrow");
        let layout = &tmp.layout;
        layout.set_network_name("mainnet").unwrap();

        // Mainnet MUST fail closed without an explicit `--mediator` public key (`C-29b`):
        assert!(
            resolve_mediator_pubkey_for_network(NetworkProfile::Mainnet, None)
                .unwrap_err()
                .contains("--mediator")
        );

        let buyer_pass = "buyer-escrow-pass-1";
        let _buyer = create_profile_wallet(layout, Some("@buyer.xcr"), buyer_pass, false).unwrap();
        let buyer_pin = ZeroizingPassphrase::new(buyer_pass.to_owned());
        let (buyer_master, _, _, _) = crate::ops::unlock_active_wallet(layout, &buyer_pin).unwrap();
        let buyer_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
            buyer_master.as_bytes(),
            layout.network_profile(),
        );
        let buyer_kp = xcr_sdk::account_keypair(buyer_net.as_bytes());
        let seller_kp = xcr_sdk::account_keypair(&[0x22; 32]);
        let med_kp = xcr_sdk::account_keypair(&[0x33; 32]);

        let script = xcr_sdk::CredScript::two_of_three_escrow(
            buyer_kp.public_key(),
            seller_kp.public_key(),
            med_kp.public_key(),
        );
        let escrow = LocalFiatEscrow {
            vault_id: Hash32::from_bytes([0x77; 32]),
            script_uri: script.to_uri(),
            seller_address: seller_kp.address(),
            buyer_address: buyer_kp.address(),
            buyer_pubkey: buyer_kp.public_key(),
            seller_pubkey: seller_kp.public_key(),
            mediator_pubkey: med_kp.public_key(),
            trade_xcr: Amount::from_credits(100).unwrap(),
            seller_bond_xcr: Amount::from_credits(15).unwrap(),
            fiat_label: "USD:Wise #42".to_owned(),
            buyer_cosig_hex: String::new(),
            settled: false,
        };
        let ticket = xcr_wallet::fiat_escrow::encode_fiat_escrow_ticket(&escrow);

        let inspected = fiat_escrow_inspect(layout, &ticket).expect("inspect Mainnet PQ ticket");
        assert_eq!(inspected.vault_id, escrow.vault_id);
        assert_eq!(inspected.trade_xcr, escrow.trade_xcr);

        let (vid, sig_hex) =
            fiat_escrow_buyer_sign(layout, &buyer_pin, &ticket).expect("buyer signs happy path");
        assert_eq!(vid, escrow.vault_id);
        assert!(xcr_wallet::fiat_escrow::decode_signature_hex(&sig_hex).is_some());

        // Reject Mainnet ticket using the Testnet demo mediator:
        let demo_med = xcr_wallet::fiat_escrow::default_community_mediator_pubkey();
        let bad_script = xcr_sdk::CredScript::two_of_three_escrow(
            buyer_kp.public_key(),
            seller_kp.public_key(),
            demo_med,
        );
        let mut bad_escrow = escrow;
        bad_escrow.mediator_pubkey = demo_med;
        bad_escrow.script_uri = bad_script.to_uri();
        let bad_ticket = xcr_wallet::fiat_escrow::encode_fiat_escrow_ticket(&bad_escrow);
        assert!(fiat_escrow_inspect(layout, &bad_ticket).is_err());

        // Reject non-PQ classical buyer key paired with an explicit rotated buyer_address (`RB2-C2`),
        // and reject BiDi control characters in `buyer_address`, before any RPC call:
        let classical_buyer_pk_hex = format!("01{}", "11".repeat(32));
        let other_addr_hex = "22".repeat(32);
        let non_pq_err = fiat_escrow_lock_with_buyer_address(
            layout,
            &buyer_pin,
            &classical_buyer_pk_hex,
            Some(&other_addr_hex),
            "10.0",
            None,
            Some(&xcr_wallet::fiat_escrow::encode_pubkey_hex66(
                &med_kp.public_key(),
            )),
            "USD:SEPA",
        )
        .expect_err("non-PQ buyer key with rotated buyer_address must fail closed");
        assert!(non_pq_err.contains("quantum-safe"), "err={non_pq_err}");

        let bidi_addr = format!("\u{202E}{other_addr_hex}");
        let bidi_err = fiat_escrow_lock_with_buyer_address(
            layout,
            &buyer_pin,
            &xcr_wallet::fiat_escrow::encode_pubkey_hex66(&buyer_kp.public_key()),
            Some(&bidi_addr),
            "10.0",
            None,
            Some(&xcr_wallet::fiat_escrow::encode_pubkey_hex66(
                &med_kp.public_key(),
            )),
            "USD:SEPA",
        )
        .expect_err("BiDi buyer_address must fail closed");
        assert!(bidi_err.contains("BiDi"), "err={bidi_err}");
    }

    #[test]
    fn offline_relay_sign_and_offline_list_work_with_zero_network() {
        let tmp = TempLayout::new("protocols-offline-relay");
        let layout = &tmp.layout;
        let pass = "offline-relay-pass-1";
        let _w = create_wallet(layout, pass, false).expect("create wallet");
        let pin = ZeroizingPassphrase::new(pass.to_owned());

        let recipient = xcr_crypto::format_payable_address(&Address::from_bytes([0x55; 32]));
        let (msg, view) = offline_relay_sign(layout, &pin, &recipient, "2.5")
            .expect("sign relayed payment completely offline");
        assert!(!msg.is_empty());
        let code = view.relay_code.expect("relay_code produced");
        assert!(code.text.starts_with(xcr_wallet::offline::RELAY_PREFIX));

        let listed = offline_list(layout, &pin).expect("offline_list works offline");
        assert_eq!(listed.outbox.len(), 1);
        assert_eq!(listed.outbox[0].tx_id, code.id);
    }

    #[test]
    fn stage2_rpcs_holder_tally_and_swap_accept_cancel_roundtrip_over_mock_rpc() {
        let tmp = TempLayout::new("protocols-stage2-swaps-polls");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let pass = "stage2-wallet-pass-1";
        let _w = create_profile_wallet(layout, Some("@trader.xcr"), pass, false).unwrap();
        switch_wallet_profile(layout, "@trader.xcr").unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c1, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let offer_id = Hash32::from_bytes([0x88; 32]);
        let bridge_nf = Hash32::from_bytes([0x99; 32]);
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
                    NodeRpcRequest::GetFeeMarket => NodeRpcResponse::FeeMarketInfo {
                        epoch: EpochId(123),
                        elastic_active: true,
                        fast_pay_min_fee_bits: MIN_BASE_FEE_BITS,
                        contract_min_fee_bits: MIN_BASE_FEE_BITS * 2,
                        pool_min_fee_bits: MIN_BASE_FEE_BITS * 3,
                    },
                    NodeRpcRequest::GetWorkCreditRate => NodeRpcResponse::WorkCreditRate {
                        epoch: EpochId(123),
                        work_per_credit_micros_ema: 2_500_000,
                        last_verified_work: 50_000,
                        last_distributed_bits: Amount::from_credits(100).unwrap().bits(),
                    },
                    NodeRpcRequest::GetStateCommitment => NodeRpcResponse::StateCommitmentInfo {
                        epoch: EpochId(123),
                        commitment_bytes: vec![0xaa, 0xbb, 0xcc, 0xdd],
                    },
                    NodeRpcRequest::GetTransportLocators { .. } => {
                        NodeRpcResponse::TransportLocators {
                            records: vec![vec![0x01, 0x02, 0x03]],
                        }
                    }
                    NodeRpcRequest::GetLocalityBridgeStatus { nullifier } => {
                        assert_eq!(nullifier, bridge_nf);
                        NodeRpcResponse::LocalityBridgeStatus {
                            accepted: true,
                            nullifier,
                            pending_outbox: 0,
                            delivered_count: 1,
                            message: "delivered".into(),
                        }
                    }
                    NodeRpcRequest::GetHolderTally { proposal_id } => {
                        NodeRpcResponse::HolderTally {
                            found: true,
                            proposal_id,
                            version: 2,
                            yes_weight: 1000,
                            no_weight: 50,
                            pool_value_at_snapshot: 2000,
                            transparent_yes_weight: 500,
                            transparent_no_weight: 10,
                            snapshot_transparent_supply: Some(5000),
                            signal_count: 12,
                            refuses: false,
                        }
                    }
                    NodeRpcRequest::SubmitHolderSignal { .. } => NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: Hash32::from_bytes([0x12; 32]),
                        amount: Amount::ZERO,
                        new_state_root: Hash32::ZERO,
                        message: "signal accepted".into(),
                    },
                    NodeRpcRequest::AcceptSwapOffer { offer_id: oid, .. } => {
                        assert_eq!(oid, offer_id);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: oid,
                            amount: Amount::from_credits(10).unwrap(),
                            new_state_root: Hash32::ZERO,
                            message: "swap accepted".into(),
                        }
                    }
                    NodeRpcRequest::CancelSwapOffer { offer_id: oid, .. } => {
                        assert_eq!(oid, offer_id);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: oid,
                            amount: Amount::from_credits(10).unwrap(),
                            new_state_root: Hash32::ZERO,
                            message: "swap cancelled".into(),
                        }
                    }
                    other => panic!("unexpected RPC in protocols test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let fm = get_fee_market(layout).expect("RPC 237 fee-market");
        assert_eq!(fm.epoch, EpochId(123));
        assert!(fm.elastic_active);

        let wcr = get_work_credit_rate(layout).expect("RPC 235 work-credit-rate");
        assert_eq!(wcr.work_per_credit_micros_ema, 2_500_000);

        let sc = get_state_commitment(layout).expect("RPC 236 state-commitment");
        assert_eq!(sc.commitment_bytes, vec![0xaa, 0xbb, 0xcc, 0xdd]);

        let locs = get_transport_locators(layout, None).expect("RPC 238 transport-locators");
        assert_eq!(locs, vec![vec![0x01, 0x02, 0x03]]);

        let bs = get_locality_bridge_status(layout, &bridge_nf.to_hex())
            .expect("RPC 240 locality-bridge-status");
        assert!(bs.accepted && bs.delivered_count == 1);

        let sub =
            submit_holder_signal(layout, vec![1, 2, 3]).expect("RPC 219 submit-holder-signal");
        assert!(sub.contains("signal accepted"));

        let tally = holder_tally(layout, Some(2), None).expect("RPC 220 holder-tally");
        assert!(tally.found && tally.version == 2 && tally.signal_count == 12);

        let acc =
            accept_swap_offer(layout, &pin, &offer_id.to_hex()).expect("RPC 217 accept-swap-offer");
        assert!(acc.contains("swap accepted"));

        let can =
            cancel_swap_offer(layout, &pin, &offer_id.to_hex()).expect("RPC 218 cancel-swap-offer");
        assert!(can.contains("swap cancelled"));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn offline_relay_sign_and_submit_scope_chain_domain_on_testnet_devnet_and_honor_slh_dsa_256s() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

        for (net_name, net_profile) in [
            ("testnet", NetworkProfile::TestnetBeta),
            ("devnet", NetworkProfile::LocalDevnet),
        ] {
            let tmp = xcr_console_node::TempLayout::new(&format!("proto-offline-{net_name}"));
            let layout = &tmp.layout;
            layout.set_network_name(net_name).unwrap();
            layout.ensure_dirs().unwrap();
            let pass = "offline-chain-pass-1";
            let _w = crate::ops::create_wallet(layout, pass, false).unwrap();
            let pin = ZeroizingPassphrase::new(pass.to_owned());
            let wallet_path = crate::profiles::active_wallet_path(layout);
            let recipient = xcr_crypto::format_payable_address(&Address::from_bytes([0x44; 32]));

            // Part A (`[HIGH-3]`): Unrotated wallet signs and submits under TestnetBeta / LocalDevnet
            // ChainDomain (never defaulting to Mainnet!).
            let (_msg, view) = offline_relay_sign(layout, &pin, &recipient, "2.5")
                .expect("offline_relay_sign on non-mainnet network");
            let code = view.relay_code.expect("relay code").text;

            let mainnet_check =
                WalletSessionService::run_legacy_cli_for_network(NetworkProfile::Mainnet, || {
                    offline::read_relay_code(&code)
                });
            assert!(
                mainnet_check.is_err(),
                "{net_name} relay code must NOT verify under Mainnet ChainDomain!"
            );

            let mut server =
                DatagramEndpoint::bind_loopback(0xc6c5, Duration::from_millis(25)).unwrap();
            let port = server.local_addr().port();
            let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
            xcr_secrets::write_owner_only_file(
                &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
                format!("{port}\n").as_bytes(),
            )
            .unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let saw_submit = Arc::new(AtomicBool::new(false));
            let saw_submit_bg = Arc::clone(&saw_submit);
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
                        NodeRpcRequest::InspectQuery { .. } => NodeRpcResponse::InspectResult {
                            kind: 0,
                            target_hex: String::new(),
                            address: Address::from_bytes([0u8; 32]),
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
                            epoch: EpochId(0),
                            authenticated_root: Hash32::ZERO,
                            inclusion_proof_bytes: Vec::new(),
                        },
                        NodeRpcRequest::GetContractReceipt { .. } => {
                            NodeRpcResponse::Error("not found".into())
                        }
                        NodeRpcRequest::ParallelLanePay { tx_id, amount, .. } => {
                            saw_submit_bg.store(true, Ordering::Relaxed);
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: tx_id,
                                amount,
                                new_state_root: Hash32::ZERO,
                                message: "relayed ok".into(),
                            }
                        }
                        other => panic!("unexpected RPC in offline relay test: {other:?}"),
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            });

            let submit_msg = offline_relay_submit(layout, &code)
                .expect("offline_relay_submit must verify and submit on active network");
            assert!(submit_msg.contains("accepted"), "msg={submit_msg}");
            assert!(saw_submit.load(Ordering::Relaxed));

            stop.store(true, Ordering::Relaxed);
            srv.join().unwrap();

            // Part B (`[HIGH-2]`): Install an in-place SLH-DSA-256s binding and confirm
            // `offline_relay_sign` signs with the rotated SLH-DSA-256s key under `net_profile`'s
            // ChainDomain rather than falling back to the revoked genesis Hybrid65 key!
            let mut sess = WalletSessionService::new(&wallet_path, net_profile)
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

            let (_rot_msg, rot_view) = offline_relay_sign(layout, &pin, &recipient, "1.25")
                .expect("offline_relay_sign with rotated SLH-DSA-256s key");
            let rot_code = rot_view.relay_code.expect("rotated relay code").text;
            let body = rot_code
                .strip_prefix(xcr_wallet::offline::RELAY_PREFIX)
                .expect("relay prefix");
            let raw = xcr_sdk::multipart_qr::b64url_decode(body).expect("b64url decode");
            let decoded_req = NodeRpcRequest::decode(&raw).expect("decode ParallelLanePay");
            let NodeRpcRequest::ParallelLanePay {
                tx_id,
                sender,
                sender_pubkey,
                recipient: rec_addr,
                lane_id,
                lane_seq,
                amount,
                fee,
                signature_bytes,
            } = decoded_req
            else {
                panic!("expected ParallelLanePay");
            };
            assert_eq!(sender, genesis_addr);
            assert_eq!(
                sender_pubkey, expected_slh_pk,
                "offline_relay_sign MUST use rotated SLH-DSA-256s key, never revoked Hybrid65"
            );
            let expected_tid = xcr_sdk::parallel_lane_pay_digest(
                &net_profile.chain_domain(),
                &sender,
                &rec_addr,
                lane_id,
                lane_seq,
                amount,
                fee,
            );
            assert_eq!(
                tx_id, expected_tid,
                "tx_id must commit to {net_name} ChainDomain"
            );
            xcr_sdk::verify_agile_account_message(
                &sender_pubkey,
                tx_id.as_bytes(),
                &signature_bytes,
            )
            .expect("SLH-DSA-256s signature must verify cleanly");
        }
    }

    #[test]
    fn rotated_slh_dsa_256s_account_binding_honored_by_swaps_fiat_escrow_and_offline() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

        let tmp = TempLayout::new("proto-s6-1-rot-all");
        let layout = &tmp.layout;
        layout.set_network_name("testnet").unwrap();
        layout.ensure_dirs().unwrap();
        let net = layout.network_profile();

        let seller_pass = "rot-seller-pass-99";
        let buyer_pass = "rot-buyer-pass-88";
        let rot_buyer_pass = "rot-buyer2-pass-77";
        let _seller = create_profile_wallet(layout, Some("@seller.xcr"), seller_pass, false)
            .expect("create seller");
        let _buyer = create_profile_wallet(layout, Some("@buyer.xcr"), buyer_pass, false)
            .expect("create buyer");
        let _rot_buyer =
            create_profile_wallet(layout, Some("@rotbuyer.xcr"), rot_buyer_pass, false)
                .expect("create rotated buyer");
        let seller_pin = ZeroizingPassphrase::new(seller_pass.to_owned());
        let buyer_pin = ZeroizingPassphrase::new(buyer_pass.to_owned());
        let rot_buyer_pin = ZeroizingPassphrase::new(rot_buyer_pass.to_owned());

        // Rotate seller and `@rotbuyer.xcr` in-place to SLH-DSA-256s (`0x07`):
        let rotate_profile = |slug: &str, pin: &ZeroizingPassphrase| {
            switch_wallet_profile(layout, slug).unwrap();
            let wp = crate::profiles::active_wallet_path(layout);
            let mut sess = WalletSessionService::new(&wp, net).unlock(pin).unwrap();
            let genesis_addr = xcr_sdk::account_keypair(sess.network_seed()).address();
            sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
                account_address: genesis_addr,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 1,
            })
            .unwrap();
            let active = WalletSessionService::new(&wp, net)
                .unlock(pin)
                .unwrap()
                .active_account();
            assert_eq!(active.address, genesis_addr);
            assert_eq!(active.public_key().scheme, SignatureScheme::SlhDsa256s);
            (genesis_addr, active.public_key())
        };
        let (seller_addr, seller_slh_pk) = rotate_profile("@seller.xcr", &seller_pin);
        let (rot_buyer_addr, rot_buyer_slh_pk) = rotate_profile("@rotbuyer.xcr", &rot_buyer_pin);
        switch_wallet_profile(layout, "@buyer.xcr").unwrap();
        let buyer_pk = WalletSessionService::new(crate::profiles::active_wallet_path(layout), net)
            .unlock(&buyer_pin)
            .unwrap()
            .active_account()
            .public_key();
        let buyer_pk_hex = xcr_wallet::fiat_escrow::encode_pubkey_hex66(&buyer_pk);
        let rot_buyer_pk_hex = xcr_wallet::fiat_escrow::encode_pubkey_hex66(&rot_buyer_slh_pk);
        let med_pk = xcr_sdk::account_keypair(&[0x5c; 32]).public_key();
        let med_pk_hex = xcr_wallet::fiat_escrow::encode_pubkey_hex66(&med_pk);

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c6, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_swap_pk = Arc::new(Mutex::new(None::<PublicKey>));
        let seen_swap_pk_bg = Arc::clone(&seen_swap_pk);
        let seen_lock_pk = Arc::new(Mutex::new(None::<PublicKey>));
        let seen_lock_pk_bg = Arc::clone(&seen_lock_pk);
        let seen_endorse_pk = Arc::new(Mutex::new(None::<PublicKey>));
        let seen_endorse_pk_bg = Arc::clone(&seen_endorse_pk);
        let saw_spend_vault = Arc::new(AtomicBool::new(false));
        let saw_spend_vault_bg = Arc::clone(&saw_spend_vault);
        let chain = net.chain_domain();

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
                    NodeRpcRequest::PostSwapOffer { offer_bytes } => {
                        struct SingleRotatedKey {
                            addr: Address,
                            pk: PublicKey,
                        }
                        impl xcr_contracts::key_rotation::AccountKeys for SingleRotatedKey {
                            fn key_record(
                                &self,
                                account: &Address,
                            ) -> Option<xcr_contracts::key_rotation::KeyRecord>
                            {
                                (*account == self.addr).then_some(
                                    xcr_contracts::key_rotation::KeyRecord {
                                        generation: 1,
                                        active_pubkey: self.pk,
                                        escape_root: None,
                                        escape_signed_only: false,
                                    },
                                )
                            }
                        }
                        assert!(
                            xcr_sdk::AtomicSwapOffer::from_bytes(&chain, &offer_bytes).is_none(),
                            "stateless NotRotated must reject rotated SLH-DSA-256s swap offer"
                        );
                        let keys = SingleRotatedKey {
                            addr: seller_addr,
                            pk: seller_slh_pk,
                        };
                        let offer =
                            xcr_sdk::AtomicSwapOffer::from_bytes_in(&keys, &chain, &offer_bytes)
                                .expect("rotated SLH-DSA-256s swap offer must verify cleanly");
                        assert_eq!(offer.maker_address, seller_addr);
                        *seen_swap_pk_bg.lock().unwrap() = Some(offer.maker_pubkey);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: offer.offer_id,
                            amount: offer.xcr_amount,
                            new_state_root: Hash32::ZERO,
                            message: "swap posted".into(),
                        }
                    }
                    NodeRpcRequest::LockScriptVault {
                        vault_id,
                        depositor,
                        depositor_pubkey,
                        amount,
                        ..
                    } => {
                        assert_eq!(depositor, seller_addr);
                        *seen_lock_pk_bg.lock().unwrap() = Some(depositor_pubkey);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: vault_id,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "escrow locked".into(),
                        }
                    }
                    NodeRpcRequest::SpendScriptVault { vault_id, .. } => {
                        saw_spend_vault_bg.store(true, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: vault_id,
                            amount: Amount::from_credits(10).unwrap(),
                            new_state_root: Hash32::ZERO,
                            message: "escrow spent".into(),
                        }
                    }
                    NodeRpcRequest::IssueOrRevokeEndorsement {
                        endorsement_id,
                        endorser,
                        endorser_pubkey,
                        ..
                    } => {
                        assert_eq!(endorser, seller_addr);
                        *seen_endorse_pk_bg.lock().unwrap() = Some(endorser_pubkey);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: endorsement_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "endorsed".into(),
                        }
                    }
                    other => panic!("unexpected RPC in rotated protocols test: {other:?}"),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. `post_swap_offer` honors rotated SLH-DSA-256s binding:
        switch_wallet_profile(layout, "@seller.xcr").unwrap();
        let swap_msg = post_swap_offer(layout, &seller_pin, "25.0", "BTC", "0.005", 7200)
            .expect("rotated seller post_swap_offer");
        assert!(swap_msg.contains("Swap offer posted"), "msg={swap_msg}");
        assert_eq!(*seen_swap_pk.lock().unwrap(), Some(seller_slh_pk));

        // 2. `fiat_escrow_lock` honors rotated seller SLH-DSA-256s binding:
        let (escrow, ticket, lock_msg) = fiat_escrow_lock(
            layout,
            &seller_pin,
            &buyer_pk_hex,
            "10.0",
            Some("1.0"),
            Some(&med_pk_hex),
            "USD:SEPA",
        )
        .expect("rotated seller fiat_escrow_lock");
        assert!(lock_msg.contains("Fiat escrow locked"), "msg={lock_msg}");
        assert_eq!(escrow.seller_pubkey, seller_slh_pk);
        assert_eq!(escrow.buyer_pubkey, buyer_pk);
        assert_eq!(*seen_lock_pk.lock().unwrap(), Some(seller_slh_pk));

        // 3. `fiat_escrow_buyer_sign` + `fiat_escrow_release` honor rotated seller SLH-DSA-256s:
        switch_wallet_profile(layout, "@buyer.xcr").unwrap();
        let (signed_vid, buyer_cosig_hex) =
            fiat_escrow_buyer_sign(layout, &buyer_pin, &ticket).expect("buyer signs happy path");
        assert_eq!(signed_vid, escrow.vault_id);

        switch_wallet_profile(layout, "@seller.xcr").unwrap();
        let rel_msg = fiat_escrow_release(layout, &seller_pin, &ticket, &buyer_cosig_hex)
            .expect("rotated seller fiat_escrow_release");
        assert!(rel_msg.contains("Fiat escrow released"), "msg={rel_msg}");
        assert!(saw_spend_vault.load(Ordering::Relaxed));
        assert_eq!(*seen_endorse_pk.lock().unwrap(), Some(seller_slh_pk));

        // 4. `fiat_escrow_buyer_sign` enforces canonical rotated buyer payout address (`CR-21` /
        // `RB2-C2`): omitting `buyer_address` for a rotated SLH-DSA-256s buyer must fail closed on
        // buyer co-sign, while passing the buyer's canonical rotated address succeeds end-to-end.
        let (_mismatched_escrow, mismatched_ticket, _) = fiat_escrow_lock(
            layout,
            &seller_pin,
            &rot_buyer_pk_hex,
            "5.0",
            Some("0.5"),
            Some(&med_pk_hex),
            "USD:ACH",
        )
        .expect("lock escrow without explicit buyer_address");
        switch_wallet_profile(layout, "@rotbuyer.xcr").unwrap();
        let mismatch_err = fiat_escrow_buyer_sign(layout, &rot_buyer_pin, &mismatched_ticket)
            .expect_err(
                "rotated buyer must reject ticket whose payout address omits rotated account",
            );
        assert!(
            mismatch_err.contains("payout address mismatch") || mismatch_err.contains("buyer"),
            "unexpected mismatch_err={mismatch_err}"
        );

        switch_wallet_profile(layout, "@seller.xcr").unwrap();
        let rot_buyer_addr_str = xcr_sdk::format_payable_address(&rot_buyer_addr);
        let (rot_escrow, rot_ticket, _) = fiat_escrow_lock_with_buyer_address(
            layout,
            &seller_pin,
            &rot_buyer_pk_hex,
            Some(&rot_buyer_addr_str),
            "5.0",
            Some("0.5"),
            Some(&med_pk_hex),
            "USD:ACH",
        )
        .expect("lock escrow for rotated SLH-DSA-256s buyer with canonical buyer_address");
        assert_eq!(rot_escrow.buyer_pubkey, rot_buyer_slh_pk);
        assert_eq!(rot_escrow.buyer_address, rot_buyer_addr);
        switch_wallet_profile(layout, "@rotbuyer.xcr").unwrap();
        let (rot_vid, rot_buyer_cosig_hex) =
            fiat_escrow_buyer_sign(layout, &rot_buyer_pin, &rot_ticket)
                .expect("rotated SLH-DSA-256s buyer fiat_escrow_buyer_sign");
        assert_eq!(rot_vid, rot_escrow.vault_id);
        let inspected_rot = fiat_escrow_inspect(layout, &rot_ticket).expect("inspect rot ticket");
        assert_eq!(inspected_rot.buyer_address, rot_buyer_addr);
        let rot_sig_bytes = xcr_sdk::hex_decode(&rot_buyer_cosig_hex).expect("valid hex");
        let rot_digest = xcr_sdk::script_vault_spend_digest(
            &net.chain_domain(),
            &inspected_rot.vault_id,
            &inspected_rot.canonical_happy_payouts(),
        );
        xcr_sdk::verify_agile_account_message(
            &rot_buyer_slh_pk,
            rot_digest.as_bytes(),
            &rot_sig_bytes,
        )
        .expect("fiat_escrow_buyer_sign MUST sign with rotated SLH-DSA-256s buyer key");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }

    #[test]
    fn swap_and_offline_state_dirs_are_isolated_per_profile() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

        let tmp = TempLayout::new("proto-s6-10-profile-iso");
        let layout = &tmp.layout;
        layout.set_network_name("testnet").unwrap();
        layout.ensure_dirs().unwrap();

        let alice_pass = "alice-iso-pass-99";
        let bob_pass = "bob-iso-pass-88";
        let _alice = create_profile_wallet(layout, Some("@alice.xcr"), alice_pass, false).unwrap();
        let _bob = create_profile_wallet(layout, Some("@bob.xcr"), bob_pass, false).unwrap();
        let alice_pin = ZeroizingPassphrase::new(alice_pass.to_owned());
        let bob_pin = ZeroizingPassphrase::new(bob_pass.to_owned());

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6c7, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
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
                if let NodeRpcRequest::PostSwapOffer { .. } = inner {
                    let resp = NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: Hash32::from_bytes([0xaa; 32]),
                        amount: Amount::from_credits(10).unwrap(),
                        new_state_root: Hash32::ZERO,
                        message: "ok".into(),
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        let rcpt = xcr_crypto::format_payable_address(&Address::from_bytes([0x66; 32]));

        // Alice posts a swap offer and signs an offline relayed payment:
        switch_wallet_profile(layout, "@alice.xcr").unwrap();
        post_swap_offer(layout, &alice_pin, "10.0", "BTC", "0.001", 7200)
            .expect("alice post_swap_offer");
        let (_, alice_view) =
            offline_relay_sign(layout, &alice_pin, &rcpt, "1.5").expect("alice offline_relay_sign");
        let alice_tx_id = alice_view.relay_code.expect("alice relay").id;

        // Bob posts a distinct swap offer and signs a distinct offline relayed payment:
        switch_wallet_profile(layout, "@bob.xcr").unwrap();
        post_swap_offer(layout, &bob_pin, "20.0", "ETH", "0.05", 7200)
            .expect("bob post_swap_offer");
        let (_, bob_view) =
            offline_relay_sign(layout, &bob_pin, &rcpt, "3.5").expect("bob offline_relay_sign");
        let bob_tx_id = bob_view.relay_code.expect("bob relay").id;

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        // 1. Neither swap secrets/expectations nor offline books may pollute shared `&layout.root`:
        assert!(
            !layout.root.join("swap_secrets.dat").exists(),
            "swap_secrets.dat must NOT be stored in shared layout.root"
        );
        assert!(
            !layout.root.join("swap_expectations.dat").exists(),
            "swap_expectations.dat must NOT be stored in shared layout.root"
        );
        for entry in fs::read_dir(&layout.root).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("offline-"),
                "offline book `{name}` must NOT be stored in shared layout.root"
            );
        }

        // 2. Alice and Bob have strictly separate swap secret & expectation stores:
        let alice_state = layout.wallets_dir().join("state").join("alice");
        let bob_state = layout.wallets_dir().join("state").join("bob");
        let alice_secrets = xcr_wallet::atomic_swaps::load_swap_secrets(&alice_state);
        let bob_secrets = xcr_wallet::atomic_swaps::load_swap_secrets(&bob_state);
        assert_eq!(alice_secrets.len(), 1);
        assert_eq!(bob_secrets.len(), 1);
        assert_ne!(alice_secrets[0].hashlock, bob_secrets[0].hashlock);
        assert!(alice_secrets[0].label.contains("BTC"));
        assert!(bob_secrets[0].label.contains("ETH"));

        // 3. Alice and Bob have strictly isolated offline books and outboxes:
        switch_wallet_profile(layout, "@alice.xcr").unwrap();
        let alice_listed = offline_list(layout, &alice_pin).expect("alice offline_list");
        assert_eq!(alice_listed.outbox.len(), 1);
        assert_eq!(alice_listed.outbox[0].tx_id, alice_tx_id);

        switch_wallet_profile(layout, "@bob.xcr").unwrap();
        let bob_listed = offline_list(layout, &bob_pin).expect("bob offline_list");
        assert_eq!(bob_listed.outbox.len(), 1);
        assert_eq!(bob_listed.outbox[0].tx_id, bob_tx_id);
        assert_ne!(alice_tx_id, bob_tx_id);

        // 4. `list_wallet_profiles` must ignore the `wallets/state/` directory:
        let profiles = crate::profiles::list_wallet_profiles(layout);
        assert_eq!(profiles, vec!["alice".to_owned(), "bob".to_owned()]);
    }

    #[test]
    fn submit_locality_bridge_commit_resolves_layout_node_dir_admin_cookie() {
        let tmp = TempLayout::new("proto-hi35-admin-cookie");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6d5, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        let _lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let state_root_hex = "ab".repeat(32);

        // 1. Without `<node_dir>/admin.cookie`, RPC 239 MUST fail closed:
        let missing_err = submit_locality_bridge_commit(
            layout,
            1,
            2,
            42,
            "10.0",
            None,
            &state_root_hex,
            vec![0x11, 0x22],
        )
        .expect_err("missing admin.cookie must fail closed");
        assert!(missing_err.contains("admin.cookie"), "err={missing_err}");

        // 2. Write a fresh owner-only `<layout.node_dir()>/admin.cookie` (no global registration!):
        let expected_cookie = xcr_secrets::load_or_create_admin_token(&layout.node_dir()).unwrap();
        let expected_nf = Hash32::from_bytes([0xee; 32]);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_valid_cookie = Arc::new(AtomicBool::new(false));
        let saw_bg = Arc::clone(&saw_valid_cookie);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                if let NodeRpcRequest::WithAdminToken { token, inner } = req
                    && token == expected_cookie
                    && let NodeRpcRequest::SubmitLocalityBridgeCommit {
                        source_zone_id: 1,
                        target_zone_id: 2,
                        source_epoch: EpochId(42),
                        ..
                    } = *inner
                {
                    saw_bg.store(true, Ordering::Relaxed);
                    let resp = NodeRpcResponse::LocalityBridgeStatus {
                        accepted: true,
                        nullifier: expected_nf,
                        pending_outbox: 1,
                        delivered_count: 0,
                        message: "queued with layout admin.cookie".into(),
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        let snap = submit_locality_bridge_commit(
            layout,
            1,
            2,
            42,
            "10.0",
            Some("10.0"),
            &state_root_hex,
            vec![0x11, 0x22],
        )
        .expect("HI-35: RPC 239 must authenticate using layout.node_dir()/admin.cookie");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert!(saw_valid_cookie.load(Ordering::Relaxed));
        assert!(snap.accepted);
        assert_eq!(snap.nullifier, expected_nf);
        assert_eq!(snap.pending_outbox, 1);
    }

    #[test]
    fn decoy_session_protocols_isolate_state_without_oracle_refusal_strings() {
        let tmp = TempLayout::new("proto-hi30-decoy");
        let layout = &tmp.layout;
        layout.set_network_name("testnet").unwrap();
        layout.ensure_dirs().unwrap();

        let real_pass = "hi30-real-pass-99";
        let decoy_pass = "hi30-decoy-pin-88";
        let _w = create_profile_wallet(layout, Some("@realuser.xcr"), real_pass, false).unwrap();
        let wallet_path = crate::profiles::active_wallet_path(layout);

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

        let real_pin = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());
        let rcpt = xcr_crypto::format_payable_address(&Address::from_bytes([0x77; 32]));

        // Primary wallet writes an offline payment into primary `wallets/state/realuser`:
        let (_, real_view) = offline_relay_sign(layout, &real_pin, &rcpt, "5.0")
            .expect("primary offline_relay_sign");
        let real_tx = real_view.relay_code.expect("real relay").id;
        let primary_state_dir = layout.wallets_dir().join("state").join("realuser");
        assert!(primary_state_dir.is_dir());
        let primary_before: Vec<_> = fs::read_dir(&primary_state_dir)
            .unwrap()
            .flatten()
            .map(|e| (e.file_name(), fs::read(e.path()).unwrap()))
            .collect();

        // 1. Decoy `offline_list` succeeds plausibly as an empty wallet (never sees primary's tx!):
        let decoy_listed = offline_list(layout, &decoy_pin)
            .expect("HI-30: decoy offline_list must succeed cleanly without oracle refusal");
        assert!(
            decoy_listed.outbox.is_empty(),
            "decoy must NEVER see primary wallet's offline outbox"
        );

        // 2. Decoy `offline_relay_sign` writes ONLY to isolated temp_dir, leaving primary untouched:
        let (_, decoy_view) = offline_relay_sign(layout, &decoy_pin, &rcpt, "1.0")
            .expect("HI-30: decoy offline_relay_sign must isolate into temp_dir");
        let decoy_tx = decoy_view.relay_code.expect("decoy relay").id;
        assert_ne!(decoy_tx, real_tx);

        // Primary `wallets/state/realuser` bytes are 100% identical before & after decoy operations!
        let primary_after: Vec<_> = fs::read_dir(&primary_state_dir)
            .unwrap()
            .flatten()
            .map(|e| (e.file_name(), fs::read(e.path()).unwrap()))
            .collect();
        assert_eq!(
            primary_before, primary_after,
            "decoy operations must write ZERO bytes into primary wallets/state/<slug>"
        );
    }
}
