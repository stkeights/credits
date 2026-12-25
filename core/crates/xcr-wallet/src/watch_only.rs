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

//! Watch-only & treasury audit wallet operations (`xcrwatch1:` export/import, remote Merkle
//! light-proof balance corroboration, V2 stealth output scanning, and sanitized tax CSV export).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_crypto::custody_codecs::sidecars::{
    AccountBindingRecord, decode_account_binding, encode_account_binding,
};
use xcr_crypto::domain_hash;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_sdk::terminal_sanitize::sanitize_terminal_text;
use xcr_sdk::{WatchOnlyDescriptor, WatchedStealthReceipt};
use xcr_state::{StateLeaf, verify_account_inclusion_proof};

use crate::node_rpc::{
    DEFAULT_RPC_TIMEOUT, check_monotonic_root_pin, cli_get_status, enforce_monotonic_root_pin,
    node_ip_class, rpc_call, sync_light_client_via_recursive_checkpoint,
};
use crate::stealth::StealthScanOptions;
use crate::wallet_file::{WalletFile, cli_network, load_wallet_seed_with_role_zeroizing};

/// Aggregated read-only treasury audit report across an `Account` and its unspent private stealth
/// outputs.
///
/// On remote non-loopback nodes (`16 H-01`), `account_balance` is verified via a Merkle
/// `LightAccountProof` (`account_balance_proved == true`), whereas remote stealth output
/// announcements are NOT yet backed by state-tree inclusion proofs (`stealth_outputs_proved ==
/// false`). `proved_total_balance` includes ONLY cryptographically proved funds (and on remote
/// nodes `total_balance` equals `proved_total_balance` so unproved remote stealth hints can never
/// fabricate a proved balance total).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchAuditReport {
    pub account_address: Address,
    pub stealth_short_code: String,
    pub handle_hint: Option<String>,
    pub account_balance: Amount,
    pub account_nonce: u64,
    pub unspent_stealth_balance: Amount,
    pub total_balance: Amount,
    pub account_balance_proved: bool,
    pub stealth_outputs_proved: bool,
    pub proved_total_balance: Amount,
    pub stealth_outputs: Vec<WatchedStealthReceipt>,
}

/// Companion `XCRABND1` sidecar (`<watch_file>.account`) storing the explicit persistent
/// canonical `account_address` when a watch-only file tracks a rotated account (`DA-C4-06`,
/// matching `xcr-console`'s `<wallet>.watch.account`).
pub fn watch_rotated_account_path(watch_file: &Path) -> PathBuf {
    let mut os = watch_file.as_os_str().to_owned();
    os.push(".account");
    PathBuf::from(os)
}

/// Parses a `xcrwatch1:<hex>` URI with optional `?account=address:...` rotated-account query
/// parameter (`DA-C4-06`, matching `xcr-console` parity), returning
/// `(descriptor_with_effective_address, rotated_account_override)`.
pub fn parse_watch_descriptor_uri(
    descriptor_uri: &str,
) -> io::Result<(WatchOnlyDescriptor, Option<Address>)> {
    let trimmed = descriptor_uri.trim();
    let (base_uri, query_opt) = match trimmed.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (trimmed, None),
    };
    let mut desc = WatchOnlyDescriptor::decode_uri(base_uri)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if let Some(ref handle) = desc.handle_hint
        && sanitize_terminal_text(handle) != *handle
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watch-only descriptor handle contains unsafe control or BiDi characters",
        ));
    }
    let mut rotated_override = None;
    if let Some(query) = query_opt {
        if sanitize_terminal_text(query) != query {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watch-only descriptor query contains unsafe control or BiDi characters",
            ));
        }
        let raw_account = query.strip_prefix("account=").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported watch-only descriptor query parameter (expected ?account=address:...)",
            )
        })?;
        if raw_account.contains('&') || raw_account.contains('?') || raw_account.contains('#') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watch-only descriptor query must contain only a single account parameter",
            ));
        }
        let rotated_addr = xcr_crypto::parse_payable_address(raw_account).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid rotated account address in watch-only descriptor query",
            )
        })?;
        if rotated_addr == Address::default() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rotated account address in watch-only descriptor cannot be all-zero",
            ));
        }
        if rotated_addr != desc.account_address {
            desc.account_address = rotated_addr;
            rotated_override = Some(rotated_addr);
        }
    }
    Ok((desc, rotated_override))
}

/// Loads `watch_file` (`XCRWCH01`) plus any persisted `<watch_file>.account` (`XCRABND1`) rotated
/// account binding sidecar (`DA-C4-06`), failing closed on corruption or permission errors.
pub fn load_watch_descriptor_with_rotated_account(
    watch_file: &Path,
) -> io::Result<(WatchOnlyDescriptor, Option<Address>)> {
    let mut desc = WatchOnlyDescriptor::load_watch_file(watch_file)?;
    let rotated_path = watch_rotated_account_path(watch_file);
    let mut rotated_override = None;
    match xcr_secrets::owner_only::read_owner_only_file(&rotated_path) {
        Ok(raw) => {
            let rec = decode_account_binding(&raw).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "watch-only rotated account binding (.watch.account) is corrupt",
                )
            })?;
            if rec.account_address == Address::default() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "watch-only rotated account binding (.watch.account) has all-zero address",
                ));
            }
            if rec.account_address != desc.account_address {
                rotated_override = Some(rec.account_address);
                desc.account_address = rec.account_address;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok((desc, rotated_override))
}

/// Exports a non-spending `xcrwatch1:...` descriptor URI for `wallet_path` on the active CLI
/// network, optionally embedding a trimmed lowercase `@name.xcr` handle hint (honoring any
/// persisted rotated account binding by emitting `?account=address:...` with the active rotated
/// public key when `active_addr != active_pubkey.to_address()`, `C-30b`, `DA-C4-06`).
pub fn cli_export_watch_descriptor(
    wallet_path: &WalletFile,
    handle_hint: Option<&str>,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (active_addr, active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let base_from_seed = WatchOnlyDescriptor::from_master_seed(seed.as_bytes(), handle_hint);
    let active_pk = active_kp.public_key();
    let pk_genesis_addr = active_pk.to_address();
    let base_desc = WatchOnlyDescriptor {
        account_address: pk_genesis_addr,
        account_pubkey: active_pk,
        stealth_view_key: base_from_seed.stealth_view_key,
        handle_hint: base_from_seed.handle_hint,
    };
    let base_uri = base_desc.encode_uri();
    if pk_genesis_addr == active_addr {
        Ok(base_uri)
    } else {
        Ok(format!(
            "{base_uri}?account={}",
            xcr_crypto::format_payable_address(&active_addr)
        ))
    }
}

/// In-memory seed variant of [`cli_export_watch_descriptor`].
pub fn cli_export_watch_descriptor_with_seed(seed: &[u8; 32], handle_hint: Option<&str>) -> String {
    WatchOnlyDescriptor::from_master_seed(seed, handle_hint).encode_uri()
}

/// Validates a `xcrwatch1:...` descriptor URI (including optional `?account=address:...` for
/// rotated accounts, `DA-C4-06`) and persists it to `watch_file` (`XCRWCH01` header) plus
/// `<watch_file>.account` (`XCRABND1`) when rotated, with owner-only file permissions.
pub fn cli_import_watch_descriptor(
    watch_file: &Path,
    descriptor_uri: &str,
) -> io::Result<WatchOnlyDescriptor> {
    let (desc, rotated_override) = parse_watch_descriptor_uri(descriptor_uri)?;
    let encoded_binding = rotated_override
        .map(|rotated_addr| {
            let rec = AccountBindingRecord {
                account_address: rotated_addr,
                active_scheme: desc.account_pubkey.scheme,
                generation: 1,
            };
            encode_account_binding(&rec).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported rotated watch-only account scheme {:?}",
                        desc.account_pubkey.scheme
                    ),
                )
            })
        })
        .transpose()?;
    let mut base_desc = desc.clone();
    base_desc.account_address = desc.account_pubkey.to_address();
    base_desc.save_watch_file(watch_file)?;
    let rotated_path = watch_rotated_account_path(watch_file);
    if let Some(encoded) = encoded_binding {
        xcr_secrets::owner_only::write_owner_only_file(&rotated_path, &encoded)?;
    } else {
        match std::fs::remove_file(&rotated_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(desc)
}

fn query_remote_status_root(node_addr: SocketAddr) -> io::Result<(EpochId, Hash32, Amount)> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status {
            epoch,
            state_root,
            circulating_supply,
            ..
        }
        | NodeRpcResponse::NetworkTelemetry {
            epoch,
            state_root,
            circulating_supply,
            ..
        } => {
            if state_root == Hash32::ZERO {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: remote node returned all-zero state_root",
                ));
            }
            Ok((epoch, state_root, circulating_supply))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus reply: {other:?}"),
        )),
    }
}

fn derive_watch_pin_key(desc: &WatchOnlyDescriptor) -> xcr_crypto::ZeroizingSeed {
    let mut vk_bytes = desc.stealth_view_key.to_bytes();
    let key = domain_hash("XCR.WATCH_ONLY.ROOTPIN.V1", &[&vk_bytes]).0;
    xcr_sdk::wipe_bytes(&mut vk_bytes);
    xcr_crypto::ZeroizingSeed::new(key)
}

#[allow(clippy::too_many_arguments)]
fn verify_remote_watch_balance_against_root(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
    max_supply: Amount,
    expected_key_record_commitment: Option<Hash32>,
    persist_root_pin: bool,
) -> io::Result<(Amount, u64)> {
    verify_remote_watch_balance_against_root_for_pin_peer(
        watch_file,
        desc,
        node_addr,
        node_addr,
        epoch,
        state_root,
        max_supply,
        expected_key_record_commitment,
        persist_root_pin,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_remote_watch_balance_against_root_for_pin_peer(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    pin_peer: SocketAddr,
    epoch: EpochId,
    state_root: Hash32,
    max_supply: Amount,
    expected_key_record_commitment: Option<Hash32>,
    persist_root_pin: bool,
) -> io::Result<(Amount, u64)> {
    let pin_key = derive_watch_pin_key(desc);
    // Read-only monotonic check BEFORE proof verification so a rogue node sending
    // `EpochId(u64::MAX)` with a forged proof can never brick `<watch>.rootpin` (`16 H-01`,
    // `IFR-05`).
    check_monotonic_root_pin(
        watch_file,
        pin_key.as_bytes(),
        cli_network(),
        pin_peer,
        epoch,
        state_root,
    )?;

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof {
            address: desc.account_address,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        key_record_commitment,
        public_key,
        last_touched_epoch,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote node reported registered Account without a valid LightAccountProof",
        ));
    };
    if authenticated_root != state_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: remote LightAccountProof root {authenticated_root} != status root {state_root}"
            ),
        ));
    }
    if balance > max_supply {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote LightAccountProof balance exceeds circulating_supply",
        ));
    }
    if let Some(expected_kr) = expected_key_record_commitment
        && key_record_commitment != expected_kr
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote LightAccountProof key_record_commitment does not match authenticated rotated KeyRecord!",
        ));
    }
    let leaf = StateLeaf {
        address: desc.account_address,
        public_key,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        last_touched_epoch,
        key_record_commitment,
    };
    if !verify_account_inclusion_proof(&inclusion_proof_bytes, &leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote node returned forged Account balance failing Merkle proof!",
        ));
    }
    // `IFR-05` / `DA-C4-06`: NEVER persist `<watch>.rootpin` from uncertified `GetStatus` calls.
    // Only cryptographically certified Suite-`0x04` checkpoints pass `persist_root_pin == true`.
    if persist_root_pin {
        enforce_monotonic_root_pin(
            watch_file,
            pin_key.as_bytes(),
            cli_network(),
            pin_peer,
            epoch,
            state_root,
        )?;
    }
    Ok((balance, nonce))
}

fn verify_remote_watch_balance_with_light_client(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    light_client: &xcr_sdk::MobileLightClient,
    expected_key_record_commitment: Option<Hash32>,
    persist_root_pin: bool,
) -> io::Result<(Amount, u64, Amount)> {
    verify_remote_watch_balance_with_light_client_for_pin_peer(
        watch_file,
        desc,
        node_addr,
        node_addr,
        light_client,
        expected_key_record_commitment,
        persist_root_pin,
    )
}

fn verify_remote_watch_balance_with_light_client_for_pin_peer(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    pin_peer: SocketAddr,
    light_client: &xcr_sdk::MobileLightClient,
    expected_key_record_commitment: Option<Hash32>,
    persist_root_pin: bool,
) -> io::Result<(Amount, u64, Amount)> {
    let epoch = light_client.latest_epoch;
    let state_root = light_client.latest_state_root;
    if state_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: refusing certified watch audit against all-zero MobileLightClient state_root",
        ));
    }
    let pin_key = derive_watch_pin_key(desc);
    check_monotonic_root_pin(
        watch_file,
        pin_key.as_bytes(),
        cli_network(),
        pin_peer,
        epoch,
        state_root,
    )?;

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof {
            address: desc.account_address,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        key_record_commitment,
        public_key,
        last_touched_epoch,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote node reported registered Account without a valid LightAccountProof",
        ));
    };
    if authenticated_root != state_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: remote LightAccountProof root {authenticated_root} != certified root {state_root}"
            ),
        ));
    }
    if let Some(expected_kr) = expected_key_record_commitment
        && key_record_commitment != expected_kr
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote LightAccountProof key_record_commitment does not match authenticated rotated KeyRecord!",
        ));
    }
    let leaf = StateLeaf {
        address: desc.account_address,
        public_key,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        last_touched_epoch,
        key_record_commitment,
    };
    // `DA-C4-01`: Extract and verify Merkle-committed `circulating_supply_bits` from the
    // verified `RadixAccountProof` (`XRP3`) bounded by `emission_ceiling_at(epoch)`.
    let committed_supply = light_client
        .verify_account_inclusion_and_supply(&inclusion_proof_bytes, &leaf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("SECURITY ALERT: {e}")))?;
    if persist_root_pin {
        enforce_monotonic_root_pin(
            watch_file,
            pin_key.as_bytes(),
            cli_network(),
            pin_peer,
            epoch,
            state_root,
        )?;
    }
    Ok((balance, nonce, committed_supply))
}

fn verify_remote_watch_balance(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    expected_key_record_commitment: Option<Hash32>,
) -> io::Result<(Amount, u64, Amount)> {
    let (epoch, state_root, max_supply) = query_remote_status_root(node_addr)?;
    let (bal, nonce) = verify_remote_watch_balance_against_root(
        watch_file,
        desc,
        node_addr,
        epoch,
        state_root,
        max_supply,
        expected_key_record_commitment,
        false,
    )?;
    Ok((bal, nonce, max_supply))
}

fn authenticate_rotated_watch_account(
    desc: &mut WatchOnlyDescriptor,
    rotated_account: Option<Address>,
    node_addr: SocketAddr,
) -> io::Result<Option<Hash32>> {
    let Some(rotated_addr) = rotated_account else {
        return Ok(None);
    };
    if rotated_addr == desc.account_pubkey.to_address() && desc.account_address == rotated_addr {
        return Ok(None);
    }
    if rotated_addr == Address::default() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rotated watch-only account address cannot be all-zero",
        ));
    }
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetKeyRecord {
            account: rotated_addr,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::KeyRecordInfo {
            account,
            record: Some(rec),
        } if account == rotated_addr && rec.active_pubkey == desc.account_pubkey => {
            desc.account_address = rotated_addr;
            Ok(Some(xcr_contracts::key_rotation::key_record_commitment(
                &rotated_addr,
                Some(&rec),
            )))
        }
        NodeRpcResponse::KeyRecordInfo { .. } => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain (missing or mismatched KeyRecord active public key).",
        )),
        NodeRpcResponse::Error(msg) => Err(io::Error::other(format!(
            "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain: {msg}"
        ))),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: rotated watch-only account binding could not be verified on-chain (unexpected RPC reply: {other:?})."
            ),
        )),
    }
}

/// Streams stealth announcements page-by-page (`O(1)` RAM, zero 16.77M truncation; `[S5-E3]`)
/// and collects ONLY outputs matching `desc` (rejecting fallback `janus_tag == [0u8; 16]` on
/// untrusted remote nodes).
fn scan_watched_stealth_outputs_streaming(
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
    require_janus_tag: bool,
) -> io::Result<Vec<WatchedStealthReceipt>> {
    let mut owned = Vec::new();
    let mut seen_addrs = std::collections::HashSet::new();
    crate::stealth::stream_stealth_outputs_since_all_windows(
        node_addr,
        0,
        options,
        DEFAULT_RPC_TIMEOUT,
        |batch| {
            let recs: Vec<xcr_sdk::AnnouncedStealthRecord> = batch
                .iter()
                .filter(|(_, rec)| !require_janus_tag || rec.6 != [0u8; 16])
                .map(|(_, rec)| rec.clone())
                .collect();
            for item in desc.scan_watched_outputs(&recs) {
                if seen_addrs.insert(item.one_time_address) {
                    owned.push(item);
                }
            }
            Ok(())
        },
    )?;
    Ok(owned)
}

/// Loads `watch_file`, queries the watched `Account` balance (enforcing Merkle `LightAccountProof`
/// verification when talking to a remote non-loopback RPC node), streams announced stealth
/// outputs page-by-page via compact headers (`[S5-E3]`, constant RAM), and decrypts owned memos.
///
/// On remote non-loopback nodes, `account_balance` is Merkle-proved while stealth output hints
/// are NOT backed by state-tree inclusion proofs; `proved_total_balance` and `total_balance` on
/// remote nodes report ONLY cryptographically proved balances (`16 H-01`).
pub fn cli_watch_audit_report(
    watch_file: &Path,
    node_addr: SocketAddr,
) -> io::Result<WatchAuditReport> {
    cli_watch_audit_report_with_options(watch_file, node_addr, &StealthScanOptions::default())
}

/// Quorum-certified variant of [`cli_watch_audit_report_with_options`] (`16 H-01`, `DA-C4-01`,
/// `DA-C4-06`): syncs `light_client` via Suite `0x04` recursive checkpoint, honors any persisted
/// `.watch.account` rotated account binding, extracts Merkle-committed `circulating_supply_bits`
/// from `RadixAccountProof` (`XRP3`) bounded by `emission_ceiling_at(epoch)`, and persists
/// `<watch>.rootpin` ONLY AFTER cryptographic verification succeeds.
pub fn cli_watch_audit_report_certified(
    watch_file: &Path,
    node_addr: SocketAddr,
    light_client: &mut xcr_sdk::MobileLightClient,
    options: &StealthScanOptions,
) -> io::Result<WatchAuditReport> {
    cli_watch_audit_report_certified_for_account(watch_file, None, node_addr, light_client, options)
}

/// Quorum-certified watch-only audit with explicit optional `rotated_account` override
/// (`DA-C4-01`, `DA-C4-06`).
pub fn cli_watch_audit_report_certified_for_account(
    watch_file: &Path,
    rotated_account: Option<Address>,
    node_addr: SocketAddr,
    light_client: &mut xcr_sdk::MobileLightClient,
    options: &StealthScanOptions,
) -> io::Result<WatchAuditReport> {
    let network = cli_network();
    if !light_client.is_pinned() && network != xcr_consensus::NetworkProfile::LocalDevnet {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: refusing unpinned MobileLightClient on Mainnet/Testnet",
        ));
    }
    match sync_light_client_via_recursive_checkpoint(light_client, node_addr, None) {
        Ok(_) => {}
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && light_client.latest_state_root != Hash32::ZERO => {}
        Err(e) => return Err(e),
    }
    let (mut desc, persisted_rotated) = load_watch_descriptor_with_rotated_account(watch_file)?;
    let effective_rotated = rotated_account.or(persisted_rotated);
    let expected_key_record_commitment =
        authenticate_rotated_watch_account(&mut desc, effective_rotated, node_addr)?;
    let (account_balance, account_nonce, committed_supply) =
        verify_remote_watch_balance_with_light_client(
            watch_file,
            &desc,
            node_addr,
            light_client,
            expected_key_record_commitment,
            true,
        )?;
    light_client.circulating_supply = committed_supply;
    let stealth_outputs = scan_watched_stealth_outputs_streaming(&desc, node_addr, options, true)?;
    let mut unspent_stealth_balance = Amount::ZERO;
    for item in &stealth_outputs {
        unspent_stealth_balance = unspent_stealth_balance
            .checked_add(item.amount)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unspent stealth balance overflow",
                )
            })?;
    }
    if unspent_stealth_balance > committed_supply {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote stealth hints exceed certified circulating_supply",
        ));
    }
    Ok(WatchAuditReport {
        account_address: desc.account_address,
        stealth_short_code: desc.stealth_short_code(),
        handle_hint: desc.handle_hint,
        account_balance,
        account_nonce,
        unspent_stealth_balance,
        total_balance: account_balance,
        account_balance_proved: true,
        stealth_outputs_proved: false,
        proved_total_balance: account_balance,
        stealth_outputs,
    })
}

/// [`cli_watch_audit_report`] with explicit [`StealthScanOptions`] (birthday epoch / view-tag
/// filtering; `[S5-E3]`).
pub fn cli_watch_audit_report_with_options(
    watch_file: &Path,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> io::Result<WatchAuditReport> {
    cli_watch_audit_report_for_account_with_options(watch_file, None, node_addr, options)
}

/// [`cli_watch_audit_report_with_options`] with optional explicit cross-wallet rotated
/// `rotated_account` (`MD-18`, `RC1-H1`, `RC2-H1a`, `RC2-H1b`, `DA-C4-06`).
///
/// Honors both an explicit `rotated_account` and any persisted `<watch_file>.account` binding,
/// authenticates the rotated binding live via `GetKeyRecord(acct)` (requiring `rec.active_pubkey
/// == desc.account_pubkey`), skips querying the unregistered dummy pubkey-derived address, and on
/// remote nodes cryptographically binds `key_record_commitment(&acct, Some(&rec))`,
/// `authenticated_root == status.state_root`, `balance <= circulating_supply`, Merkle inclusion
/// proof, and read-only monotonic `<watch>.rootpin` verification directly to `acct` without ever
/// mutating `<watch>.rootpin` from uncertified `GetStatus` replies (`IFR-05`).
pub fn cli_watch_audit_report_for_account_with_options(
    watch_file: &Path,
    rotated_account: Option<Address>,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> io::Result<WatchAuditReport> {
    let (mut desc, persisted_rotated) = load_watch_descriptor_with_rotated_account(watch_file)?;
    let effective_rotated = rotated_account.or(persisted_rotated);
    let expected_key_record_commitment =
        authenticate_rotated_watch_account(&mut desc, effective_rotated, node_addr)?;

    let (account_found, mut account_balance, mut account_nonce) = match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount {
            address: desc.account_address,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            nonce,
            ..
        } => (true, balance, nonce),
        NodeRpcResponse::AccountInfo { found: false, .. } => (false, Amount::ZERO, 0),
        NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GetAccount reply: {other:?}"),
            ));
        }
    };

    let is_remote = node_ip_class(node_addr).is_some();
    let mut remote_max_supply: Option<Amount> = None;
    let account_balance_proved = if is_remote {
        if !account_found {
            // Do NOT persist an unverified remote root pin when refusing an unproved `found: false`
            // (`16 H-01`).
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: remote node reported account not found without a non-existence proof; refusing to report an unverified zero balance (query a trusted local node to confirm an unfunded account)",
            ));
        }
        let (verified_bal, verified_nonce, max_supply) = verify_remote_watch_balance(
            watch_file,
            &desc,
            node_addr,
            expected_key_record_commitment,
        )?;
        account_balance = verified_bal;
        account_nonce = verified_nonce;
        remote_max_supply = Some(max_supply);
        true
    } else {
        false
    };

    let stealth_outputs =
        scan_watched_stealth_outputs_streaming(&desc, node_addr, options, is_remote)?;

    let mut unspent_stealth_balance = Amount::ZERO;
    for item in &stealth_outputs {
        unspent_stealth_balance = unspent_stealth_balance
            .checked_add(item.amount)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unspent stealth balance overflow",
                )
            })?;
    }
    if let Some(max_supply) = remote_max_supply
        && unspent_stealth_balance > max_supply
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote stealth hints exceed node circulating_supply",
        ));
    }
    let proved_total_balance = if account_balance_proved {
        account_balance
    } else {
        Amount::ZERO
    };
    let total_balance = if is_remote {
        // Never add unproved remote stealth hints into the proved total balance (`16 H-01`).
        proved_total_balance
    } else {
        account_balance
            .checked_add(unspent_stealth_balance)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "total watched treasury balance overflow",
                )
            })?
    };

    Ok(WatchAuditReport {
        account_address: desc.account_address,
        stealth_short_code: desc.stealth_short_code(),
        handle_hint: desc.handle_hint,
        account_balance,
        account_nonce,
        unspent_stealth_balance,
        total_balance,
        account_balance_proved,
        stealth_outputs_proved: false,
        proved_total_balance,
        stealth_outputs,
    })
}

/// Sanitizes an arbitrary text cell for RFC-4180 CSV output and defuses spreadsheet formula
/// injection (`=`, `+`, `-`, `@`, fullwidth formula prefixes, and control characters).
pub fn sanitize_watch_csv_cell(s: &str) -> String {
    let single_line: String = s
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first = trimmed
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .chars()
        .next();
    let formula = matches!(
        first,
        Some('=' | '+' | '-' | '@' | '\u{ff1d}' | '\u{ff0b}' | '\u{ff0d}' | '\u{ff20}')
    );
    let defused = if formula {
        format!("'{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if defused.contains([',', '"']) {
        format!("\"{}\"", defused.replace('"', "\"\""))
    } else {
        defused
    }
}

/// Formats a [`WatchAuditReport`] as a clean accounting/tax CSV
/// (`kind,address_or_output,amount_xcr,amount_bits,memo`) and returns `(csv_text, row_count)`.
pub fn format_watch_audit_tax_csv(report: &WatchAuditReport) -> (String, usize) {
    let mut csv = String::from("kind,address_or_output,amount_xcr,amount_bits,memo\n");
    let account_memo = report
        .handle_hint
        .as_deref()
        .map(sanitize_watch_csv_cell)
        .unwrap_or_default();
    csv.push_str(&format!(
        "account,{},{},{},{}\n",
        report.account_address.to_hex(),
        report.account_balance.to_decimal_string(),
        report.account_balance.bits(),
        account_memo,
    ));
    for out in &report.stealth_outputs {
        let memo_cell = out
            .memo
            .as_deref()
            .map(sanitize_watch_csv_cell)
            .unwrap_or_default();
        csv.push_str(&format!(
            "stealth_output,{},{},{},{}\n",
            out.one_time_address.to_hex(),
            out.amount.to_decimal_string(),
            out.amount.bits(),
            memo_cell,
        ));
    }
    let rows = 1 + report.stealth_outputs.len();
    (csv, rows)
}

/// Queries a live [`WatchAuditReport`] from `node_addr` and writes a sanitized accounting/tax CSV
/// (`kind,address_or_output,amount_xcr,amount_bits,memo`) to `csv_path`, returning the number of
/// exported rows.
pub fn cli_watch_export_tax_csv(
    watch_file: &Path,
    csv_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<usize> {
    let report = cli_watch_audit_report(watch_file, node_addr)?;
    let (csv, rows) = format_watch_audit_tax_csv(&report);
    xcr_sdk::owner_only::write_owner_only_file(csv_path, csv.as_bytes())?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_file::save_wallet_seed;
    use std::fs;
    use std::time::Duration;
    use xcr_crypto::{derive_stealth_output_with_memo_key, seal_stealth_memo_v2};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

    #[test]
    fn watch_tax_csv_sanitizes_formula_injection_and_commas() {
        let report = WatchAuditReport {
            account_address: Address::from_bytes([0x11; 32]),
            stealth_short_code: String::from("xcrsid1_test"),
            handle_hint: Some(String::from("@treasury.xcr")),
            account_balance: Amount::from_credits(500).unwrap(),
            account_nonce: 4,
            unspent_stealth_balance: Amount::from_bits(
                12 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
            ),
            total_balance: Amount::from_bits(
                512 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
            ),
            account_balance_proved: true,
            stealth_outputs_proved: false,
            proved_total_balance: Amount::from_credits(500).unwrap(),
            stealth_outputs: vec![WatchedStealthReceipt {
                one_time_address: Address::from_bytes([0x22; 32]),
                amount: Amount::from_bits(
                    12 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
                ),
                view_tag: 0x07,
                stealth_tweak: [0x33; 32],
                memo: Some(String::from("=CMD|' /C calc'!A0, \"Invoice #9\"")),
            }],
        };

        let (csv, rows) = format_watch_audit_tax_csv(&report);
        assert_eq!(rows, 2);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "kind,address_or_output,amount_xcr,amount_bits,memo"
        );
        assert!(lines[1].starts_with("account,11111111"));
        assert!(lines[1].ends_with(",500.000000000000,500000000000000,'@treasury.xcr"));
        assert!(lines[2].starts_with("stealth_output,22222222"));
        assert!(lines[2].ends_with(
            ",12.500000000000,12500000000000,\"'=CMD|' /C calc'!A0, \"\"Invoice #9\"\"\""
        ));
    }

    #[test]
    fn export_import_and_live_watch_audit_report_over_rpc() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_wallet_watch_audit_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_sdk::owner_only::create_owner_only_dir(&dir).unwrap();

        let wallet_file = WalletFile::new(dir.join("treasury.wallet"));
        let watch_file = dir.join("treasury.watch");
        let csv_file = dir.join("audit.csv");
        let master_seed = xcr_sdk::new_master_seed();
        save_wallet_seed(&wallet_file, &master_seed).unwrap();

        let uri = cli_export_watch_descriptor(&wallet_file, Some("@CoreTreasury.xcr")).unwrap();
        let imported = cli_import_watch_descriptor(&watch_file, &uri).unwrap();
        assert_eq!(imported.handle_hint.as_deref(), Some("@coretreasury.xcr"));

        let (stealth_out, _tweak, memo_key) =
            derive_stealth_output_with_memo_key(&imported.stealth_meta_address(), &[0x61; 32])
                .unwrap();
        let enc_memo = seal_stealth_memo_v2(&memo_key, "Ecosystem Grant #7");

        let expected_addr = imported.account_address;
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7719_0001,
            Duration::from_millis(150),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = stop.clone();

        let server = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, expected_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(250).unwrap(),
                            nonce: 9,
                            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let all = [xcr_p2p::rpc::CompactStealthHeaderWire {
                            seq: 0,
                            view_tag: stealth_out.view_tag,
                            pq_view_tag: stealth_out.view_tag,
                            epoch_hint: 5,
                            short_digest: [
                                stealth_out.one_time_address.0[0],
                                stealth_out.one_time_address.0[1],
                            ],
                        }];
                        let start = (since_seq as usize).min(all.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: all[start..].to_vec(),
                            next_seq: all.len() as u64,
                            total_seq: all.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let rec = (
                            stealth_out.one_time_address,
                            Amount::from_credits(45).unwrap(),
                            stealth_out.ephemeral_pub,
                            stealth_out.view_tag,
                            enc_memo.clone(),
                            stealth_out.kem_ciphertext.clone(),
                            stealth_out.janus_tag,
                            stealth_out.out_ciphertext.clone(),
                        );
                        let records = seqs
                            .into_iter()
                            .filter(|&s| s == 0)
                            .map(|s| (s, rec.clone()))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records }
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        let report = cli_watch_audit_report(&watch_file, node_addr).unwrap();
        assert_eq!(report.account_address, expected_addr);
        assert_eq!(report.account_balance, Amount::from_credits(250).unwrap());
        assert_eq!(report.account_nonce, 9);
        assert_eq!(
            report.unspent_stealth_balance,
            Amount::from_credits(45).unwrap()
        );
        assert_eq!(report.total_balance, Amount::from_credits(295).unwrap());
        assert_eq!(report.stealth_outputs.len(), 1);
        assert_eq!(
            report.stealth_outputs[0].memo.as_deref(),
            Some("Ecosystem Grant #7")
        );

        let rows = cli_watch_export_tax_csv(&watch_file, &csv_file, node_addr).unwrap();
        assert_eq!(rows, 2);
        assert!(xcr_sdk::owner_only::is_owner_only(&csv_file));
        let csv_bytes = xcr_sdk::owner_only::read_owner_only_file(&csv_file).unwrap();
        let csv_text = String::from_utf8(csv_bytes).unwrap();
        assert!(csv_text.contains("Ecosystem Grant #7"));
        assert!(csv_text.contains("250.000000000000"));
        assert!(csv_text.contains("45.000000000000"));

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc2_h1_remote_rotated_watch_only_authenticates_key_record_commitment_and_blocks_forgeries() {
        use std::fs;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;
        use xcr_state::AuthenticatedStateTree;

        let dir = std::env::temp_dir().join(format!(
            "xcr_watch_rc2_h1_test_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_sdk::owner_only::create_owner_only_dir(&dir).unwrap();
        let watch_file = dir.join("rotated.watch");

        let seed = [0x61u8; 32];
        let mut desc = WatchOnlyDescriptor::from_master_seed(&seed, Some("@rotated.xcr"));
        desc.save_watch_file(&watch_file).unwrap();

        let rotated_addr = Address::from_bytes([0xab; 32]);
        let active_pk = desc.account_pubkey;
        let rec = xcr_contracts::key_rotation::KeyRecord {
            generation: 3,
            active_pubkey: active_pk,
            escape_root: None,
            escape_signed_only: false,
        };
        let expected_kr_comm =
            xcr_contracts::key_rotation::key_record_commitment(&rotated_addr, Some(&rec));
        desc.account_address = rotated_addr;

        let real_bal = Amount::from_credits(700).unwrap();
        let supply = Amount::from_credits(1_000).unwrap();

        let good_leaf = StateLeaf {
            address: rotated_addr,
            public_key: active_pk,
            balance: real_bal,
            nonce: 5,
            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(12),
            key_record_commitment: expected_kr_comm,
        };
        let good_tree = AuthenticatedStateTree::build(vec![good_leaf]);
        let (_, good_branch) = good_tree.prove(&rotated_addr).unwrap();

        // Victim leaf with `Hash32::ZERO` key_record_commitment (unrotated victim spoofed by rogue remote node):
        let victim_leaf = StateLeaf {
            key_record_commitment: Hash32::ZERO,
            ..good_leaf
        };
        let victim_tree = AuthenticatedStateTree::build(vec![victim_leaf]);
        let (_, victim_branch) = victim_tree.prove(&rotated_addr).unwrap();

        // Over-supply leaf:
        let inflated_leaf = StateLeaf {
            balance: Amount::from_credits(5_000).unwrap(),
            ..good_leaf
        };
        let inflated_tree = AuthenticatedStateTree::build(vec![inflated_leaf]);
        let (_, inflated_branch) = inflated_tree.prove(&rotated_addr).unwrap();

        // mode 0 = victim mismatched key_record_commitment, 1 = wrong status state_root,
        // mode 2 = balance > circulating_supply, 3 = valid Merkle-bound rotated proof
        let mode = Arc::new(AtomicU8::new(0));
        let mode_bg = Arc::clone(&mode);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7719_c201,
            Duration::from_millis(50),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let cur_mode = mode_bg.load(Ordering::SeqCst);
                let resp = match req {
                    NodeRpcRequest::GetStatus => {
                        let root = match cur_mode {
                            0 => victim_tree.root(),
                            1 => Hash32::from_bytes([0x55; 32]),
                            2 => inflated_tree.root(),
                            _ => good_tree.root(),
                        };
                        NodeRpcResponse::Status {
                            epoch: EpochId(12),
                            state_root: root,
                            circulating_supply: supply,
                            total_burned: Amount::ZERO,
                            finalized_tx_count: 1,
                            validator_address: rotated_addr,
                        }
                    }
                    NodeRpcRequest::GetLightAccountProof { address } => {
                        assert_eq!(address, rotated_addr);
                        let (leaf, root, branch_bytes) = match cur_mode {
                            0 => (&victim_leaf, victim_tree.root(), victim_branch.to_bytes()),
                            2 => (
                                &inflated_leaf,
                                inflated_tree.root(),
                                inflated_branch.to_bytes(),
                            ),
                            _ => (&good_leaf, good_tree.root(), good_branch.to_bytes()),
                        };
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: root,
                            balance: leaf.balance,
                            nonce: leaf.nonce,
                            daily_limit: leaf.daily_limit,
                            daily_spent: leaf.daily_spent,
                            current_day: leaf.current_day,
                            key_record_commitment: leaf.key_record_commitment,
                            public_key: leaf.public_key,
                            last_touched_epoch: leaf.last_touched_epoch,
                            inclusion_proof_bytes: branch_bytes,
                        }
                    }
                    other => panic!("unexpected RPC in rc2_h1 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 0: Forged GetKeyRecord against unrotated victim's Merkle-proved StateLeaf MUST fail:
        mode.store(0, Ordering::SeqCst);
        let err_kr =
            verify_remote_watch_balance(&watch_file, &desc, node_addr, Some(expected_kr_comm))
                .expect_err("mismatched Merkle-committed key_record_commitment must fail closed");
        assert!(
            err_kr.to_string().contains("key_record_commitment"),
            "err_kr={err_kr}"
        );

        // 1: LightAccountProof authenticated_root != GetStatus state_root MUST fail:
        mode.store(1, Ordering::SeqCst);
        let err_root =
            verify_remote_watch_balance(&watch_file, &desc, node_addr, Some(expected_kr_comm))
                .expect_err("mismatched status state_root must fail closed");
        assert!(
            err_root.to_string().contains("status root"),
            "err_root={err_root}"
        );

        // 2: Balance exceeding circulating_supply MUST fail:
        mode.store(2, Ordering::SeqCst);
        let err_sup =
            verify_remote_watch_balance(&watch_file, &desc, node_addr, Some(expected_kr_comm))
                .expect_err("balance exceeding circulating_supply must fail closed");
        assert!(
            err_sup.to_string().contains("circulating_supply"),
            "err_sup={err_sup}"
        );

        // 3: Valid Merkle-bound rotated proof passes and pins monotonic root:
        mode.store(3, Ordering::SeqCst);
        let (bal, nonce, max_sup) =
            verify_remote_watch_balance(&watch_file, &desc, node_addr, Some(expected_kr_comm))
                .expect("valid Merkle-committed rotated proof must pass");
        assert_eq!(bal, real_bal);
        assert_eq!(nonce, 5);
        assert_eq!(max_sup, supply);

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn da_c4_06_rotated_watch_uri_account_persistence_and_certified_xrp3_audit() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use std::time::Duration;
        use xcr_crypto::SignatureScheme;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_sdk::{RotatedAccountBinding, account_keypair_for_scheme};
        use xcr_state::{LedgerState, WalRecord};

        let dir = std::env::temp_dir().join(format!(
            "xcr_da_c4_06_tg07_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Create rotated SLH-DSA-256s wallet and export `xcrwatch1:...?account=address:...` URI:
        let wallet_path = dir.join("treasury.wallet");
        let wf = WalletFile::new(&wallet_path);
        let master_seed = [0x71u8; 32];
        crate::wallet_file::save_wallet_seed(&wf, &master_seed).unwrap();
        let net_seed = crate::wallet_file::cli_keys_seed(&master_seed);
        let canonical_addr = xcr_sdk::account_keypair(&net_seed).address();
        let slh_kp = account_keypair_for_scheme(&net_seed, SignatureScheme::SlhDsa256s).unwrap();
        let slh_pk = slh_kp.public_key();
        assert_ne!(slh_pk.to_address(), canonical_addr);
        crate::key_change::save_rotated_account_binding(
            &wallet_path,
            &RotatedAccountBinding {
                account_address: canonical_addr,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 2,
            },
        )
        .unwrap();

        let uri = cli_export_watch_descriptor(&wf, Some("@treasury.xcr")).unwrap();
        assert!(
            uri.contains("?account=address:"),
            "rotated wallet export must emit ?account=address:... URI, got: {uri}"
        );

        // Reject unsafe BiDi/control query parameters and unknown query keys:
        assert!(parse_watch_descriptor_uri(&format!("{uri}\u{202E}")).is_err());
        let base_only = uri.split('?').next().unwrap();
        assert!(parse_watch_descriptor_uri(&format!("{base_only}?foo=bar")).is_err());

        // 2. Import persists both `<watch>` and `<watch>.account` (`XCRABND1`):
        let watch_file = dir.join("treasury.watch");
        let imported = cli_import_watch_descriptor(&watch_file, &uri).unwrap();
        assert_eq!(imported.account_address, canonical_addr);
        assert_eq!(imported.account_pubkey, slh_pk);
        assert!(watch_rotated_account_path(&watch_file).exists());

        let (reloaded, persisted_override) =
            load_watch_descriptor_with_rotated_account(&watch_file).unwrap();
        assert_eq!(reloaded.account_address, canonical_addr);
        assert_eq!(persisted_override, Some(canonical_addr));

        // 3. Build real `LedgerState` with rotated KeyRecord and real `XRP3` proof:
        let epoch = EpochId(20);
        let supply = Amount::from_credits(1_200).unwrap();
        let real_bal = Amount::from_credits(650).unwrap();
        let key_rec = xcr_contracts::key_rotation::KeyRecord {
            generation: 2,
            active_pubkey: slh_pk,
            escape_root: None,
            escape_signed_only: false,
        };
        let mut ledger = LedgerState::default();
        ledger.latest_epoch = epoch;
        ledger.circulating_supply = supply;
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: canonical_addr,
                public_key: slh_pk,
                state: AccountState::new(real_bal, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        ledger.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: None,
                address: canonical_addr,
                record: key_rec,
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        let good_root = ledger.state_merkle_root();
        let (good_leaf, good_proof) = ledger.prove_account(&canonical_addr).expect("XRP3 proof");
        let good_wire = good_proof.to_bytes();

        let mut tampered_proof = good_proof.clone();
        tampered_proof.circulating_supply_bits = supply.bits() + 99;
        let tampered_wire = tampered_proof.to_bytes();

        // mode 0 = tampered XRP3 supply, mode 1 = valid XRP3 supply
        let mode = Arc::new(AtomicU8::new(0));
        let mode_bg = Arc::clone(&mode);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let mut ep = DatagramEndpoint::bind_loopback(0xc594, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let cur = mode_bg.load(Ordering::SeqCst);
                let resp = match req {
                    NodeRpcRequest::GetRecursiveCheckpoint { .. } => {
                        NodeRpcResponse::RecursiveCheckpoint {
                            found: false,
                            proof_suite_id: 0,
                            from_epoch: 0,
                            to_epoch: 0,
                            state_root: Hash32::ZERO,
                            committee_root: Hash32::ZERO,
                            checkpoint_bytes: Vec::new(),
                        }
                    }
                    NodeRpcRequest::GetKeyRecord { account } => {
                        assert_eq!(account, canonical_addr);
                        NodeRpcResponse::KeyRecordInfo {
                            account,
                            record: Some(key_rec),
                        }
                    }
                    NodeRpcRequest::GetLightAccountProof { address } => {
                        assert_eq!(address, canonical_addr);
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: good_root,
                            balance: good_leaf.balance,
                            nonce: good_leaf.nonce,
                            daily_limit: good_leaf.daily_limit,
                            daily_spent: good_leaf.daily_spent,
                            current_day: good_leaf.current_day,
                            key_record_commitment: good_leaf.key_record_commitment,
                            public_key: good_leaf.public_key,
                            last_touched_epoch: good_leaf.last_touched_epoch,
                            inclusion_proof_bytes: if cur == 0 {
                                tampered_wire.clone()
                            } else {
                                good_wire.clone()
                            },
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince { .. } => {
                        NodeRpcResponse::StealthHeadersSince {
                            headers: Vec::new(),
                            next_seq: 0,
                            total_seq: 0,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthOutputsSince { .. } => {
                        NodeRpcResponse::StealthOutputs {
                            outputs: Vec::new(),
                        }
                    }
                    other => panic!("unexpected RPC in da_c4_06 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let pin_path = crate::node_rpc::root_pin_path(&watch_file);

        // Mode 0: tampered XRP3 circulating_supply_bits fails closed and writes no pin:
        mode.store(0, Ordering::SeqCst);
        let mut lc_bad = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            good_root,
            Hash32::from_bytes([0x66; 32]),
            1,
        )
        .unwrap();
        let err = cli_watch_audit_report_certified(
            &watch_file,
            node_addr,
            &mut lc_bad,
            &StealthScanOptions::default(),
        )
        .expect_err("tampered XRP3 watch audit must fail closed");
        assert!(err.to_string().contains("RadixAccountProof"), "err={err}");
        assert!(!pin_path.exists());

        // Mode 1: valid XRP3 certified audit verifies rotated account, commits supply, and pins root:
        mode.store(1, Ordering::SeqCst);
        let mut lc_ok = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            epoch,
            good_root,
            Hash32::from_bytes([0x66; 32]),
            1,
        )
        .unwrap();
        let report = cli_watch_audit_report_certified(
            &watch_file,
            node_addr,
            &mut lc_ok,
            &StealthScanOptions::default(),
        )
        .expect("certified rotated watch audit with valid XRP3 must succeed");
        assert_eq!(report.account_address, canonical_addr);
        assert_eq!(report.account_balance, real_bal);
        assert!(report.account_balance_proved);
        assert_eq!(lc_ok.circulating_supply, supply);
        // Loopback nodes intentionally skip `<watch>.rootpin`; verify WAN peer pinning persists
        // cleanly for the certified rotated descriptor:
        let wan_peer: SocketAddr = "203.0.113.10:9400".parse().unwrap();
        let (wan_bal, _, wan_sup) = verify_remote_watch_balance_with_light_client_for_pin_peer(
            &watch_file,
            &reloaded,
            node_addr,
            wan_peer,
            &lc_ok,
            Some(good_leaf.key_record_commitment),
            true,
        )
        .unwrap();
        assert_eq!(wan_bal, real_bal);
        assert_eq!(wan_sup, supply);
        assert!(pin_path.exists());

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn c5_tg3_uncertified_watch_get_status_never_persists_root_pin_while_certified_does() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_primitives::{AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT};
        use xcr_state::{LedgerState, WalRecord};

        let dir = std::env::temp_dir().join(format!(
            "xcr_c5_tg3_rootpin_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let watch_file = dir.join("ifr05.watch");
        let seed = [0x82u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&seed, None);
        desc.save_watch_file(&watch_file).unwrap();
        let pin_path = crate::node_rpc::root_pin_path(&watch_file);

        let cert_epoch = EpochId(20);
        let supply = Amount::from_credits(1_000).unwrap();
        let bal = Amount::from_credits(300).unwrap();

        let mut ledger = LedgerState::default();
        ledger.latest_epoch = cert_epoch;
        ledger.circulating_supply = supply;
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: desc.account_address,
                public_key: desc.account_pubkey,
                state: AccountState::new(bal, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        let cert_root = ledger.state_merkle_root();
        let (cert_leaf, cert_proof) = ledger.prove_account(&desc.account_address).unwrap();
        let cert_wire = cert_proof.to_bytes();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc595, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let server = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        // Adversarial uncertified node claims EpochId(u64::MAX)!
                        epoch: EpochId(u64::MAX),
                        state_root: cert_root,
                        circulating_supply: supply,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        validator_address: desc.account_address,
                    },
                    NodeRpcRequest::GetRecursiveCheckpoint { .. } => {
                        NodeRpcResponse::RecursiveCheckpoint {
                            found: false,
                            proof_suite_id: 0,
                            from_epoch: 0,
                            to_epoch: 0,
                            state_root: Hash32::ZERO,
                            committee_root: Hash32::ZERO,
                            checkpoint_bytes: Vec::new(),
                        }
                    }
                    NodeRpcRequest::GetLightAccountProof { address } => {
                        assert_eq!(address, desc.account_address);
                        NodeRpcResponse::LightAccountProof {
                            found: true,
                            authenticated_root: cert_root,
                            balance: cert_leaf.balance,
                            nonce: cert_leaf.nonce,
                            daily_limit: cert_leaf.daily_limit,
                            daily_spent: cert_leaf.daily_spent,
                            current_day: cert_leaf.current_day,
                            key_record_commitment: cert_leaf.key_record_commitment,
                            public_key: cert_leaf.public_key,
                            last_touched_epoch: cert_leaf.last_touched_epoch,
                            inclusion_proof_bytes: cert_wire.clone(),
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince { .. } => {
                        NodeRpcResponse::StealthHeadersSince {
                            headers: Vec::new(),
                            next_seq: 0,
                            total_seq: 0,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthOutputsSince { .. } => {
                        NodeRpcResponse::StealthOutputs {
                            outputs: Vec::new(),
                        }
                    }
                    other => panic!("unexpected RPC in c5_tg3 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let wan_peer: SocketAddr = "203.0.113.20:9400".parse().unwrap();

        // 1. Uncertified `GetStatus(EpochId(u64::MAX))` with `persist_root_pin = false` against a
        //    WAN peer MUST NEVER create `<watch>.rootpin` (`IFR-05`):
        let (v_bal, _) = verify_remote_watch_balance_against_root_for_pin_peer(
            &watch_file,
            &desc,
            node_addr,
            wan_peer,
            EpochId(u64::MAX),
            cert_root,
            supply,
            None,
            false,
        )
        .unwrap();
        assert_eq!(v_bal, bal);
        assert!(
            !pin_path.exists(),
            "IFR-05: uncertified GetStatus must NEVER create <watch>.rootpin"
        );

        // 2. Certified Suite-0x04 verification (`persist_root_pin = true`) against WAN peer DOES
        //    create `<watch>.rootpin` at `EpochId(20)`:
        let mut lc_cert = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            cert_epoch,
            cert_root,
            Hash32::from_bytes([0x44; 32]),
            1,
        )
        .unwrap();
        let (c_bal, _, c_sup) = verify_remote_watch_balance_with_light_client_for_pin_peer(
            &watch_file,
            &desc,
            node_addr,
            wan_peer,
            &lc_cert,
            None,
            true,
        )
        .unwrap();
        assert_eq!(c_bal, bal);
        assert_eq!(c_sup, supply);
        assert!(
            pin_path.exists(),
            "certified Suite-0x04 audit must persist <watch>.rootpin"
        );
        let pin_bytes_after_cert = fs::read(&pin_path).unwrap();

        // Also verify full public `cli_watch_audit_report_certified` succeeds cleanly:
        let report = cli_watch_audit_report_certified(
            &watch_file,
            node_addr,
            &mut lc_cert,
            &StealthScanOptions::default(),
        )
        .unwrap();
        assert_eq!(report.account_balance, bal);
        assert_eq!(lc_cert.circulating_supply, supply);

        // 3. Subsequent uncertified `GetStatus(EpochId(u64::MAX))` (`persist_root_pin = false`)
        //    against WAN peer MUST NOT mutate `<watch>.rootpin`:
        let _ = verify_remote_watch_balance_against_root_for_pin_peer(
            &watch_file,
            &desc,
            node_addr,
            wan_peer,
            EpochId(u64::MAX),
            cert_root,
            supply,
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            fs::read(&pin_path).unwrap(),
            pin_bytes_after_cert,
            "IFR-05: uncertified GetStatus must NEVER mutate an existing <watch>.rootpin"
        );

        // 4. Certified rollback (`epoch 19 < 20`) and same-epoch equivocation (`root != pinned`)
        //    against WAN peer MUST be rejected by the persisted `<watch>.rootpin`!
        let lc_rollback = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            EpochId(19),
            cert_root,
            Hash32::from_bytes([0x44; 32]),
            1,
        )
        .unwrap();
        assert!(
            verify_remote_watch_balance_with_light_client_for_pin_peer(
                &watch_file,
                &desc,
                node_addr,
                wan_peer,
                &lc_rollback,
                None,
                true,
            )
            .is_err(),
            "certified watch audit must reject epoch rollback below pinned root"
        );

        let lc_equiv = xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            cert_epoch,
            Hash32::from_bytes([0xEE; 32]),
            Hash32::from_bytes([0x44; 32]),
            1,
        )
        .unwrap();
        assert!(
            verify_remote_watch_balance_with_light_client_for_pin_peer(
                &watch_file,
                &desc,
                node_addr,
                wan_peer,
                &lc_equiv,
                None,
                true,
            )
            .is_err(),
            "certified watch audit must reject same-epoch state_root equivocation"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc_core_3_04_import_watch_descriptor_rejects_non_agile_rotated_uri_before_touching_disk() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_rc3_04_watch_atomic_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let existing_watch = dir.join("treasury.watch");
        let existing_account = watch_rotated_account_path(&existing_watch);
        let fresh_watch = dir.join("fresh.watch");
        let fresh_account = watch_rotated_account_path(&fresh_watch);

        // 1. Seed a valid existing rotated watch-only file on disk.
        let valid_seed = [0x33u8; 32];
        let valid_base = WatchOnlyDescriptor::from_master_seed(&valid_seed, Some("@audit.xcr"));
        let valid_rotated_addr = Address::from_bytes([0xA1; 32]);
        let valid_uri = format!(
            "{}?account={}",
            valid_base.encode_uri(),
            xcr_crypto::format_payable_address(&valid_rotated_addr)
        );
        cli_import_watch_descriptor(&existing_watch, &valid_uri).unwrap();
        let before_watch_bytes = fs::read(&existing_watch).unwrap();
        let before_account_bytes = fs::read(&existing_account).unwrap();

        // 2. Construct a watch URI whose pubkey uses a non-agile scheme (`Ed25519`) paired with
        //    a `?account=` rotated override so `parse_watch_descriptor_uri` succeeds but
        //    `encode_account_binding` fails closed.
        let non_agile_pk = xcr_crypto::PublicKey {
            scheme: xcr_crypto::SignatureScheme::Ed25519,
            merkle_root: Hash32::from_bytes([0x55; 32]),
        };
        let bad_desc = WatchOnlyDescriptor {
            account_address: non_agile_pk.to_address(),
            account_pubkey: non_agile_pk,
            stealth_view_key: valid_base.stealth_view_key,
            handle_hint: None,
        };
        let bad_uri = format!(
            "{}?account={}",
            bad_desc.encode_uri(),
            xcr_crypto::format_payable_address(&Address::from_bytes([0xB2; 32]))
        );

        // Overwriting an existing watch file MUST fail BEFORE mutating `<watch_file>` or `.account`.
        let err_existing = cli_import_watch_descriptor(&existing_watch, &bad_uri).unwrap_err();
        assert_eq!(err_existing.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            fs::read(&existing_watch).unwrap(),
            before_watch_bytes,
            "RC-CORE-3-04: failed ?account= import MUST NOT clobber existing <watch_file>"
        );
        assert_eq!(
            fs::read(&existing_account).unwrap(),
            before_account_bytes,
            "RC-CORE-3-04: failed ?account= import MUST NOT clobber existing <watch_file>.account"
        );

        // Importing to a fresh path MUST fail without leaving any partial `<watch_file>` behind.
        let err_fresh = cli_import_watch_descriptor(&fresh_watch, &bad_uri).unwrap_err();
        assert_eq!(err_fresh.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !fresh_watch.exists(),
            "RC-CORE-3-04: failed ?account= import MUST NOT create partial <watch_file>"
        );
        assert!(!fresh_account.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
