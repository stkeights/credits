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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Pending `@handle.xcr` auto-claim, zero-balance fee sponsorship vouchers, and post-quantum
//! `ML-KEM-768` device pairing wallet helpers (`IFR-06`, `IFR-21`).

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_contracts::account_registration::sign_account_registration_with_key;
use xcr_contracts::handles::sign_handle_register_with_keypair_and_fee;
use xcr_crypto::custody_codecs::random_handle_register_salt;
use xcr_crypto::{PublicKey, ZeroizingSeed, os_random_32, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{
    Address, Amount, ChainDomain, DEFAULT_ACCOUNT_DAILY_LIMIT, Hash32, MIN_BASE_FEE_BITS,
};
use xcr_sdk::device_pairing::{
    ApprovedPairingResult, PairingPayload, approve_device_pairing_full_seed,
    approve_device_pairing_with_grant,
};
use xcr_sdk::{
    DevicePairingReceiver, LimitedKeyGrant, covered_fee_digest, format_xcr_handle,
    normalize_xcr_handle, verify_address_sig,
};
pub use xcr_wire_protocol::cold_sign_wire::{
    SPONSOR_VOUCHER_DOMAIN, SPONSOR_VOUCHER_PREFIX, SponsoredFeeVoucherWire,
};

use crate::handles::{cli_register_handle, cli_resolve_onchain_handle};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::transfers::cli_get_balance;
use crate::wallet_file::{
    WalletFile, cli_chain, cli_sidecar_path, cli_sidecar_path_for_role,
    load_master_seed_with_role_zeroizing, load_wallet_seed_with_role_zeroizing, save_wallet_seed,
};

/// Returns the `<wallet>.pending_handle` sidecar path beside `wallet_path`.
pub fn pending_handle_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".pending_handle");
    PathBuf::from(name)
}

/// Normalizes `raw_handle` via [`normalize_xcr_handle`] and persists it owner-only in
/// `<wallet>.pending_handle` so the wallet automatically claims it as soon as its `Account`
/// receives funds. Returns the normalized handle name (e.g. `"alice"`).
pub fn save_pending_handle(wallet_path: &Path, raw_handle: &str) -> io::Result<String> {
    let norm = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid @handle `{}` (expected 3..=24 chars of [a-z0-9_-])",
                raw_handle.trim()
            ),
        )
    })?;
    xcr_sdk::owner_only::write_owner_only_file(
        &pending_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )?;
    Ok(norm)
}

/// Reads the normalized pending handle stored in `<wallet>.pending_handle`, or `None` if no
/// handle is waiting to be claimed.
pub fn load_pending_handle(wallet_path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(pending_handle_path(wallet_path)) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let norm = normalize_xcr_handle(trimmed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed handle stored in <wallet>.pending_handle",
                )
            })?;
            Ok(Some(norm))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removes `<wallet>.pending_handle` if present.
pub fn clear_pending_handle(wallet_path: &Path) -> io::Result<()> {
    match fs::remove_file(pending_handle_path(wallet_path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Checks whether `<wallet>.pending_handle` can now be claimed on `node_addr`:
/// - If no pending handle exists, returns `Ok(None)`.
/// - If the handle is already owned on-chain by this wallet, clears `<wallet>.pending_handle` and
///   returns `Ok(None)`.
/// - Queries the node's live epoch to compute the exact consensus Dutch-decay / density handle fee
///   (`20 HIGH-11`), checks balance against `fee + MIN_BASE_FEE_BITS`, registers via
///   [`cli_register_handle`], and clears `<wallet>.pending_handle` when accepted.
pub fn cli_try_auto_claim_pending_handle(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<Option<(String, NodeRpcResponse)>> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pending_path = if role.is_decoy() {
        cli_sidecar_path_for_role(wallet_path.path(), seed.as_bytes(), role, "pending_handle")
    } else {
        pending_handle_path(wallet_path.path())
    };
    let norm = match fs::read_to_string(&pending_path) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            normalize_xcr_handle(trimmed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed handle stored in <wallet>.pending_handle",
                )
            })?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let (my_address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );

    if let NodeRpcResponse::HandleResolution {
        found: true, owner, ..
    } = cli_resolve_onchain_handle(&norm, node_addr)?
    {
        if owner == my_address {
            let _ = fs::remove_file(&pending_path);
        }
        return Ok(None);
    }

    let (_, acct_resp) = cli_get_balance(wallet_path, node_addr)?;
    let NodeRpcResponse::AccountInfo {
        found: true,
        balance,
        ..
    } = acct_resp
    else {
        return Ok(None);
    };

    let current_epoch = match rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT) {
        Ok(NodeRpcResponse::Status { epoch, .. })
        | Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) => epoch.0,
        _ => 0,
    };
    let launch_dutch_epochs = match crate::cli_network() {
        xcr_consensus::NetworkProfile::LocalDevnet => 0,
        _ => xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
    };
    let handle_fee = xcr_contracts::handles::handle_registration_fee_at(
        &norm,
        current_epoch,
        launch_dutch_epochs,
        0,
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid pending handle"))?;
    let required_bits = handle_fee.bits().saturating_add(MIN_BASE_FEE_BITS);
    if balance.bits() < required_bits {
        return Ok(None);
    }

    let (formatted, resp) = cli_register_handle(wallet_path, &norm, node_addr)?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let _ = fs::remove_file(&pending_path);
    }
    Ok(Some((formatted, resp)))
}

/// Canonical signed off-chain fee sponsorship voucher (`IFR-06`, `xcrsponsor1:`), delegated
/// directly to `xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire`.
pub type SponsoredFeeVoucher = SponsoredFeeVoucherWire;

/// Verifies a self-contained `sign_covered_fee` signature over `covered_fee_digest(chain, sponsored_tx_id, max_fee)`.
///
/// Supports both genesis accounts (`sponsor_pubkey.to_address() == *sponsor`) and rotated
/// post-quantum sponsors (`SLH-DSA-256s` / `HybridMlDsa87`, `MD-18`). Callers with ledger state
/// MUST additionally enforce `may_act(state, sponsor, sponsor_pubkey)`.
pub fn verify_covered_fee(
    chain: &ChainDomain,
    sponsor: &Address,
    sponsor_pubkey: &PublicKey,
    sponsored_tx_id: &Hash32,
    max_fee: Amount,
    signature_bytes: &[u8],
) -> bool {
    if max_fee.is_zero() {
        return false;
    }
    let digest = covered_fee_digest(chain, sponsored_tx_id, max_fee);
    if sponsor_pubkey.to_address() == *sponsor {
        verify_address_sig(sponsor_pubkey, sponsor, &digest, signature_bytes)
    } else {
        sponsor_pubkey.scheme.is_quantum_safe_account()
            && xcr_crypto::verify_agile_signature_bytes(
                sponsor_pubkey,
                digest.as_bytes(),
                signature_bytes,
                None,
                None,
            )
            .is_ok()
    }
}

/// Signs a canonical [`SponsoredFeeVoucherWire`] (`xcrsponsor1:`) with `sponsor_seed` on the
/// active [`cli_chain`], honoring rotated accounts registered for `sponsor_seed` (`IFR-06`).
pub fn cli_issue_fee_sponsorship_with_seed(
    sponsor_seed: &[u8; 32],
    beneficiary: Address,
    max_fee: Amount,
    expires_unix: u64,
) -> io::Result<SponsoredFeeVoucher> {
    if max_fee.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored max_fee must be greater than zero",
        ));
    }
    if expires_unix == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored fee voucher expires_unix must be non-zero",
        ));
    }
    let (sponsor, mut kp, _) = crate::key_change::resolve_active_account_for_seed(sponsor_seed);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&os_random_32()[..16]);
    SponsoredFeeVoucherWire::sign_for_sponsor(
        &cli_chain(),
        sponsor,
        &mut kp,
        beneficiary,
        max_fee.bits(),
        expires_unix,
        nonce,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Issues a canonical signed [`SponsoredFeeVoucherWire`] (`xcrsponsor1:`) from `sponsor_wallet`
/// covering up to `max_fee` for `beneficiary`'s onboarding (`SponsoredRegisterAccount` /
/// `SponsoredRegisterOrTransferHandle`) until `expires_unix` (`IFR-06`).
pub fn cli_issue_fee_sponsorship(
    sponsor_wallet: &WalletFile,
    beneficiary: Address,
    max_fee: Amount,
    expires_unix: u64,
) -> io::Result<SponsoredFeeVoucher> {
    if max_fee.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored max_fee must be greater than zero",
        ));
    }
    if expires_unix == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored fee voucher expires_unix must be non-zero",
        ));
    }
    let (seed, role) = load_wallet_seed_with_role_zeroizing(sponsor_wallet)?;
    let (sponsor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(sponsor_wallet.path()),
        seed.as_bytes(),
    );
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&os_random_32()[..16]);
    SponsoredFeeVoucherWire::sign_for_sponsor(
        &cli_chain(),
        sponsor,
        &mut kp,
        beneficiary,
        max_fee.bits(),
        expires_unix,
        nonce,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Verifies that `voucher` has not expired at `now_unix` and carries a valid signature on
/// [`cli_chain`] (cryptographically binding `beneficiary`, `max_fee_bits`, `expires_unix`, and
/// `nonce` via [`SponsoredFeeVoucherWire`]; `IFR-06`, `16 H-05`, `MD-18`).
///
/// Supports both genesis sponsors (`sponsor_pubkey.to_address() == sponsor`) and rotated
/// post-quantum sponsors (`SLH-DSA-256s` / `HybridMlDsa87`).
pub fn verify_fee_sponsorship(voucher: &SponsoredFeeVoucher, now_unix: u64) -> bool {
    if voucher.expires_unix == 0 {
        return false;
    }
    let chain = cli_chain();
    if voucher.sponsor_pubkey.to_address() == voucher.sponsor {
        voucher.verify(&chain, now_unix)
    } else {
        voucher.sponsor_pubkey.scheme.is_quantum_safe_account()
            && voucher.verify_for_state_lookup(&chain, now_unix)
    }
}

fn parse_sponsor_voucher_input(raw: &str) -> io::Result<SponsoredFeeVoucherWire> {
    let trimmed = raw.trim();
    if let Some(v) = SponsoredFeeVoucherWire::from_uri(trimmed) {
        return Ok(v);
    }
    if let Some(bytes) = xcr_sdk::hex_decode(trimmed)
        && let Some(v) = SponsoredFeeVoucherWire::decode(&bytes)
    {
        return Ok(v);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid sponsor voucher (expected `xcrsponsor1:<base64url>` URI or canonical hex bytes)",
    ))
}

/// Opens `beneficiary_wallet`'s on-chain `Account` with zero balance using a sponsor-signed
/// `xcrsponsor1:` [`SponsoredFeeVoucherWire`] (`NodeRpcRequest::SponsoredRegisterAccount`,
/// tag `221`, `IFR-06`).
pub fn cli_sponsored_register_account(
    beneficiary_wallet: &WalletFile,
    voucher_uri: &str,
    daily_limit: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    let voucher = parse_sponsor_voucher_input(voucher_uri)?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(beneficiary_wallet)?;
    let (address, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(beneficiary_wallet.path()),
        seed.as_bytes(),
    );
    if voucher.beneficiary != address {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sponsor voucher beneficiary {} does not match wallet account {address}",
                voucher.beneficiary
            ),
        ));
    }
    let sponsor_voucher_bytes = voucher
        .try_encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let limit = match daily_limit {
        Some(explicit) => explicit,
        None if role.is_decoy() => DEFAULT_ACCOUNT_DAILY_LIMIT,
        None => crate::daily_limit::load_effective_daily_limit(beneficiary_wallet.path(), now_unix)
            .unwrap_or(DEFAULT_ACCOUNT_DAILY_LIMIT),
    };
    let grant_from_miner = Amount::ZERO;
    let (_, public_key, signature) =
        sign_account_registration_with_key(&cli_chain(), &mut kp, limit, grant_from_miner);
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SponsoredRegisterAccount {
            address,
            public_key,
            grant_from_miner,
            daily_limit: limit,
            signature,
            sponsor_voucher_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((address, resp))
}

#[allow(clippy::too_many_arguments)]
fn build_sponsored_register_handle_request(
    chain: &ChainDomain,
    actor: Address,
    kp: &mut xcr_crypto::Keypair,
    norm: &str,
    stealth_uri: &str,
    voucher: &SponsoredFeeVoucherWire,
    base_fee_bits: u128,
    base_fee: Amount,
    salt: [u8; 16],
) -> io::Result<(String, NodeRpcRequest)> {
    let sponsor_voucher_bytes = voucher
        .try_encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut norm_out = String::new();
    let (req, final_fee) = crate::helpers::build_weight_fee_request(
        base_fee_bits.max(MIN_BASE_FEE_BITS),
        base_fee,
        |eff_fee| {
            let (norm_signed, signed_actor, actor_pubkey, signed_fee, tx_id, signature_bytes) =
                sign_handle_register_with_keypair_and_fee(
                    chain,
                    actor,
                    kp,
                    norm,
                    stealth_uri,
                    eff_fee,
                    salt,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            norm_out = norm_signed.clone();
            Ok::<_, io::Error>(NodeRpcRequest::SponsoredRegisterOrTransferHandle {
                is_transfer: false,
                tx_id,
                normalized_name: norm_signed,
                actor: signed_actor,
                actor_pubkey,
                target_owner: signed_actor,
                stealth_uri: stealth_uri.to_owned(),
                fee: signed_fee,
                salt,
                signature_bytes,
                sponsor_voucher_bytes: sponsor_voucher_bytes.clone(),
            })
        },
    )?;
    if final_fee.bits() > voucher.max_fee_bits {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "weight-scaled handle fee ({} bits) exceeds sponsor voucher max_fee_bits ({})",
                final_fee.bits(),
                voucher.max_fee_bits
            ),
        ));
    }
    Ok((format_xcr_handle(&norm_out), req))
}

/// Registers `@name.xcr` on-chain for `beneficiary_wallet` with fee paid by a sponsor-signed
/// `xcrsponsor1:` [`SponsoredFeeVoucherWire`] (`NodeRpcRequest::SponsoredRegisterOrTransferHandle`,
/// tag `222`, `IFR-06`, `MD-18`).
pub fn cli_sponsored_register_handle(
    beneficiary_wallet: &WalletFile,
    raw_handle: &str,
    voucher_uri: &str,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let voucher = parse_sponsor_voucher_input(voucher_uri)?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(beneficiary_wallet)?;
    let (actor, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(beneficiary_wallet.path()),
        seed.as_bytes(),
    );
    if voucher.beneficiary != actor {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sponsor voucher beneficiary {} does not match wallet account {actor}",
                voucher.beneficiary
            ),
        ));
    }
    let norm = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)",
        )
    })?;
    let base_fee = match fee_override {
        Some(f) if !f.is_zero() => f,
        _ => {
            let current_epoch =
                match rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT) {
                    Ok(NodeRpcResponse::Status { epoch, .. })
                    | Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) => epoch.0,
                    _ => 0,
                };
            let launch_dutch_epochs = match crate::cli_network() {
                xcr_consensus::NetworkProfile::LocalDevnet => 0,
                _ => xcr_contracts::handles::DEFAULT_HANDLE_LAUNCH_DUTCH_EPOCHS,
            };
            xcr_contracts::handles::handle_registration_fee_at(
                &norm,
                current_epoch,
                launch_dutch_epochs,
                0,
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid handle"))?
        }
    };
    let stealth_uri = xcr_sdk::stealth_keypair(seed.as_bytes())
        .meta_address()
        .to_uri();
    let salt = random_handle_register_salt();
    let (formatted, req) = build_sponsored_register_handle_request(
        &cli_chain(),
        actor,
        &mut kp,
        &norm,
        &stealth_uri,
        &voucher,
        MIN_BASE_FEE_BITS,
        base_fee,
        salt,
    )?;
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    Ok((formatted, resp))
}

/// Default spend cap (`25 XCR`) for companion devices paired via [`cli_approve_device_pairing`]
/// (`C-29a`: scoped revocable `LimitedKeyGrant` by default, never exposing root `master_seed`).
pub const DEFAULT_PAIRED_DEVICE_MAX_SPEND_CREDITS: u64 = 25;

/// Default validity lifetime (`30 days`) for companion device pairing grants.
pub const DEFAULT_PAIRED_DEVICE_GRANT_SECS: u64 = 30 * 86_400;

/// What kind of authority was imported into `target_wallet` by
/// [`cli_complete_device_pairing_into_wallet`] (`C-29a`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletedWalletPairingKind {
    /// Full root `master_seed` migration (`approve_device_pairing_full_seed`).
    FullMasterSeed,
    /// Revocable scoped device sub-key + owner-signed `xcrlimitkey1_...` grant saved beside the
    /// wallet (`approve_device_pairing` default).
    ScopedDeviceGrant { grant_uri: String },
}

/// Verified outcome of completing a mutually-authenticated V2 `ML-KEM-768` device pairing bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedWalletPairing {
    pub kind: CompletedWalletPairingKind,
    pub sender_address: Address,
    pub handle_hint: Option<String>,
}

/// **Recommended default (`C-29a`):** approves a mutually-authenticated V2 `xcrpair2:` request by
/// issuing a revocable scoped [`LimitedKeyGrant`] (`25 XCR`, `30 days`) + fresh companion sub-key
/// seed, NEVER exposing `source_wallet`'s root `master_seed`.
///
/// Display [`ApprovedPairingResult::confirmation_words`] on this device so the new device can
/// verify the 6-word mutual SAS before importing!
pub fn cli_approve_device_pairing(
    source_wallet: &WalletFile,
    request_uri: &str,
    expected_six_words: &str,
    handle_hint: Option<&str>,
) -> io::Result<ApprovedPairingResult> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_800_000_000, |d| d.as_secs());
    let max_spend = Amount::from_credits(u128::from(DEFAULT_PAIRED_DEVICE_MAX_SPEND_CREDITS))
        .unwrap_or_else(|| Amount::from_bits(MIN_BASE_FEE_BITS));
    cli_approve_device_pairing_with_grant(
        source_wallet,
        request_uri,
        expected_six_words,
        max_spend,
        None,
        now_unix.saturating_add(DEFAULT_PAIRED_DEVICE_GRANT_SECS),
        handle_hint,
    )
}

/// Approves a V2 `xcrpair2:` pairing request with an explicit scoped [`LimitedKeyGrant`]
/// (`max_spend`, `allowed_recipient`, `expiry_unix`), returning the `xcrpaired2:` bundle and
/// 6-word mutual confirmation SAS (`C-29a`).
#[allow(clippy::too_many_arguments)]
pub fn cli_approve_device_pairing_with_grant(
    source_wallet: &WalletFile,
    request_uri: &str,
    expected_six_words: &str,
    max_spend: Amount,
    allowed_recipient: Option<Address>,
    expiry_unix: u64,
    handle_hint: Option<&str>,
) -> io::Result<ApprovedPairingResult> {
    let (net_seed, role) = load_wallet_seed_with_role_zeroizing(source_wallet)?;
    let (active_addr, mut sender_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(source_wallet.path()),
        net_seed.as_bytes(),
    );
    let mut subkey_raw = os_random_32();
    let mut grant_entropy = os_random_32();
    let grant = LimitedKeyGrant::issue_for_account(
        &cli_chain(),
        active_addr,
        &mut sender_kp,
        max_spend,
        allowed_recipient,
        expiry_unix,
        grant_entropy,
    )
    .map_err(|e| {
        zeroize_bytes(&mut subkey_raw);
        zeroize_bytes(&mut grant_entropy);
        io::Error::new(io::ErrorKind::InvalidInput, e)
    })?;
    zeroize_bytes(&mut grant_entropy);
    let device_subkey_seed = ZeroizingSeed::new(subkey_raw);
    zeroize_bytes(&mut subkey_raw);
    approve_device_pairing_with_grant(
        request_uri,
        expected_six_words,
        &mut sender_kp,
        device_subkey_seed,
        &grant,
        handle_hint,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
}

/// **Explicit full-authority migration (`C-29a`):** approves a V2 `xcrpair2:` request transferring
/// `source_wallet`'s root `master_seed` (`PairingPayload::FullMasterSeed`). Only invoke after
/// explicit user confirmation for full wallet replacement rather than companion-device pairing.
pub fn cli_approve_device_pairing_full_seed(
    source_wallet: &WalletFile,
    request_uri: &str,
    expected_six_words: &str,
    handle_hint: Option<&str>,
) -> io::Result<ApprovedPairingResult> {
    let (master, role) = load_master_seed_with_role_zeroizing(source_wallet)?;
    let net_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(master.as_bytes(), crate::cli_network());
    let (_, mut sender_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(source_wallet.path()),
        net_seed.as_bytes(),
    );
    approve_device_pairing_full_seed(
        request_uri,
        expected_six_words,
        &mut sender_kp,
        master.as_bytes(),
        handle_hint,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
}

/// Completes a mutually-authenticated V2 `xcrpaired2:` post-quantum `ML-KEM-768` pairing bundle on
/// the new device (`C-29a`, `MD-18`, `HI-32`, `RB2-H2`), consuming `receiver` by value so its
/// ephemeral decapsulation key is zeroized immediately.
///
/// Offline wrapper around [`cli_complete_device_pairing_into_wallet_verified`] passing no node RPC
/// or explicit `expected_sender_pubkey`: when `expected_sender_address` is pinned for a rotated
/// `ScopedDeviceGrant` sender (`expected != completed.sender_pubkey.to_address()`), this wrapper
/// FAILS CLOSED (never trusting a self-attesting oracle!). Pass a node endpoint or an explicit
/// `expected_sender_pubkey` to [`cli_complete_device_pairing_into_wallet_verified`] to verify
/// rotated senders on chain.
pub fn cli_complete_device_pairing_into_wallet(
    receiver: DevicePairingReceiver,
    bundle_uri: &str,
    confirmation_words: &str,
    expected_sender_address: Option<&Address>,
    target_wallet: &WalletFile,
) -> io::Result<CompletedWalletPairing> {
    cli_complete_device_pairing_into_wallet_verified(
        receiver,
        bundle_uri,
        confirmation_words,
        expected_sender_address,
        None,
        None,
        target_wallet,
    )
}

/// Authenticated variant of [`cli_complete_device_pairing_into_wallet`] (`RB2-H2`):
///
/// Verifies `confirmation_words` (6-word mutual SAS shown on the approving device), AEAD tag,
/// sender PQ signature, optional `expected_sender_pubkey` pin, and optional
/// `expected_sender_address` pin. Whenever `expected_sender_address` differs from
/// `completed.sender_pubkey.to_address()` (a rotated account), authenticates
/// `expected -> completed.sender_pubkey` strictly against either:
/// 1. an explicit caller-supplied `expected_sender_pubkey` matching `completed.sender_pubkey`, OR
/// 2. live on-chain `GetKeyRecord(expected)` from `node_addr` with
///    `record.active_pubkey == completed.sender_pubkey`.
///
/// Fails closed BEFORE wiping any sidecars or writing `target_wallet` if neither authenticates the
/// rotated binding.
pub fn cli_complete_device_pairing_into_wallet_verified(
    receiver: DevicePairingReceiver,
    bundle_uri: &str,
    confirmation_words: &str,
    expected_sender_address: Option<&Address>,
    expected_sender_pubkey: Option<&PublicKey>,
    node_addr: Option<SocketAddr>,
    target_wallet: &WalletFile,
) -> io::Result<CompletedWalletPairing> {
    let completed = receiver
        .complete(bundle_uri, confirmation_words, None)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let signing_sender_address = completed.sender_pubkey.to_address();

    if let Some(expected_pk) = expected_sender_pubkey
        && completed.sender_pubkey != *expected_pk
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sender signing public key does not match pinned expected_sender_pubkey",
        ));
    }

    let authenticate_rotated_sender =
        |expected: Address| -> io::Result<xcr_contracts::key_rotation::KeyRecord> {
            if !completed.sender_pubkey.scheme.is_quantum_safe_account() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rotated pairing sender must use a quantum-safe account key",
                ));
            }
            if let Some(expected_pk) = expected_sender_pubkey
                && *expected_pk == completed.sender_pubkey
            {
                return Ok(xcr_contracts::key_rotation::KeyRecord {
                    generation: 1,
                    active_pubkey: *expected_pk,
                    escape_root: None,
                    escape_signed_only: false,
                });
            }
            if let Some(node) = node_addr {
                let rec = crate::key_change::cli_key_record(&expected, node)?.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "sender signing key does not match pinned --sender-address {expected} (no on-chain KeyRecord found)"
                        ),
                    )
                })?;
                if rec.active_pubkey != completed.sender_pubkey {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "sender signing key does not match on-chain KeyRecord active key for pinned --sender-address {expected}"
                        ),
                    ));
                }
                return Ok(rec);
            }
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sender signing key does not match pinned --sender-address (provide --node to verify rotated key record)",
            ))
        };

    let mut verified_sender_address = signing_sender_address;
    let parsed_grant_uri: Option<String> = match completed.payload {
        PairingPayload::FullMasterSeed(ref master_seed) => {
            if let Some(&expected) = expected_sender_address {
                if expected == signing_sender_address {
                    verified_sender_address = signing_sender_address;
                } else {
                    let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
                        master_seed.as_bytes(),
                        crate::cli_network(),
                    );
                    let genesis_addr = xcr_sdk::account_keypair(net_seed.as_bytes()).address();
                    let derived_matches = expected == genesis_addr
                        && completed.sender_pubkey.scheme.is_quantum_safe_account()
                        && xcr_sdk::account_keypair_for_scheme(
                            net_seed.as_bytes(),
                            completed.sender_pubkey.scheme,
                        )
                        .is_some_and(|kp| kp.public_key() == completed.sender_pubkey);
                    if derived_matches {
                        verified_sender_address = genesis_addr;
                    } else {
                        let _ = authenticate_rotated_sender(expected)?;
                        verified_sender_address = expected;
                    }
                }
            }
            None
        }
        PairingPayload::ScopedDeviceGrant {
            ref grant_bytes, ..
        } => {
            let grant_uri = String::from_utf8(grant_bytes.clone()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "paired scoped device grant is not valid UTF-8",
                )
            })?;
            if let Some(&expected) = expected_sender_address {
                if expected == signing_sender_address {
                    verified_sender_address = signing_sender_address;
                } else {
                    // RB2-H2: Authenticate `expected -> completed.sender_pubkey` via on-chain
                    // `GetKeyRecord` or caller-pinned `expected_sender_pubkey` (NEVER a
                    // self-attesting oracle!), THEN verify the grant under that verified record.
                    let verified_rec = authenticate_rotated_sender(expected)?;
                    struct VerifiedKeyRecord(Address, xcr_contracts::key_rotation::KeyRecord);
                    impl xcr_contracts::key_rotation::AccountKeys for VerifiedKeyRecord {
                        fn key_record(
                            &self,
                            account: &Address,
                        ) -> Option<xcr_contracts::key_rotation::KeyRecord>
                        {
                            (*account == self.0).then_some(self.1)
                        }
                    }
                    let grant_raw = grant_uri
                        .trim()
                        .strip_prefix(LimitedKeyGrant::PREFIX)
                        .and_then(xcr_sdk::hex_decode);
                    let keys = VerifiedKeyRecord(expected, verified_rec);
                    let canonical_ok = grant_raw
                        .as_deref()
                        .and_then(|raw| LimitedKeyGrant::from_bytes_in(&keys, &cli_chain(), raw))
                        .is_some_and(|g| {
                            g.owner == expected && g.owner_pubkey == completed.sender_pubkey
                        });
                    if canonical_ok {
                        verified_sender_address = expected;
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "pairing grant owner/key mismatch for pinned --sender-address {expected}"
                            ),
                        ));
                    }
                }
            }
            Some(grant_uri)
        }
    };

    // `HI-32`: Wipe all stale sidecars across networks AFTER verification succeeds and BEFORE
    // persisting the newly paired seed so no old `.accountbinding`, `.pooltarget`, `.stealthcursor`,
    // `.paired_grant`, or `.balance` can poison the newly paired device wallet.
    crate::vault_session::WalletVault::wipe_all_sidecars_at(target_wallet.path())?;

    let kind = match completed.payload {
        PairingPayload::FullMasterSeed(ref master_seed) => {
            save_wallet_seed(target_wallet, master_seed.as_bytes())?;
            CompletedWalletPairingKind::FullMasterSeed
        }
        PairingPayload::ScopedDeviceGrant {
            ref device_subkey_seed,
            ..
        } => {
            let grant_uri = parsed_grant_uri.unwrap_or_default();
            save_wallet_seed(target_wallet, device_subkey_seed.as_bytes())?;
            xcr_sdk::owner_only::write_owner_only_file(
                &cli_sidecar_path(target_wallet.path(), "paired_grant"),
                grant_uri.as_bytes(),
            )?;
            CompletedWalletPairingKind::ScopedDeviceGrant { grant_uri }
        }
    };
    Ok(CompletedWalletPairing {
        kind,
        sender_address: verified_sender_address,
        handle_hint: completed.handle_hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

    #[test]
    fn pending_handle_auto_claim_waits_for_funds_and_clears_on_acceptance() {
        let dir = std::env::temp_dir().join(format!("xcr-pending-hdl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let wallet = WalletFile::new(dir.join("new_user.wallet"));
        save_wallet_seed(&wallet, &[0x52; 32]).unwrap();

        assert!(save_pending_handle(wallet.path(), "ab").is_err());
        let norm = save_pending_handle(wallet.path(), "@Alice.XCR").unwrap();
        assert_eq!(norm, "alice");
        assert_eq!(
            load_pending_handle(wallet.path()).unwrap().as_deref(),
            Some("alice")
        );

        let live_balance_bits = Arc::new(AtomicU64::new(0));
        let bal_srv = Arc::clone(&live_balance_bits);
        let mut node = DatagramEndpoint::bind_loopback(0xa401, Duration::from_millis(300)).unwrap();
        let node_addr = node.local_addr();

        let srv = thread::spawn(move || {
            let mut registered = false;
            while !registered {
                let Ok((src, pkt)) = node.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(50_000),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::ResolveHandle { .. } => NodeRpcResponse::HandleResolution {
                        found: false,
                        normalized_name: "alice".to_owned(),
                        owner: Address([0; 32]),
                        stealth_uri: String::new(),
                        owner_since_epoch: 0,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_bits(u128::from(bal_srv.load(Ordering::SeqCst))),
                        nonce: 0,
                        daily_limit: Amount::from_credits(250).unwrap(),
                    },
                    NodeRpcRequest::RegisterOrTransferHandle {
                        is_transfer: false,
                        tx_id,
                        normalized_name,
                        fee,
                        ..
                    } => {
                        assert_eq!(normalized_name, "alice");
                        registered = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: fee,
                            new_state_root: Hash32::from_bytes([0x88; 32]),
                            message: "handle registered".to_owned(),
                        }
                    }
                    other => panic!("unexpected RPC in pending handle test: {other:?}"),
                };
                node.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        // 1. Zero balance -> stays pending, no registration attempted:
        assert!(
            cli_try_auto_claim_pending_handle(&wallet, node_addr)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            load_pending_handle(wallet.path()).unwrap().as_deref(),
            Some("alice")
        );

        // 2. Fund Account with 1.000000 XCR (>= 0.10 XCR fee + MIN_BASE_FEE_BITS) -> auto-claims
        // and clears `<wallet>.pending_handle`:
        live_balance_bits.store(
            Amount::from_credits(1).unwrap().bits() as u64,
            Ordering::SeqCst,
        );
        let claimed = cli_try_auto_claim_pending_handle(&wallet, node_addr)
            .unwrap()
            .expect("expected auto-claim once funded");
        assert_eq!(claimed.0, "@alice.xcr");
        assert!(matches!(
            claimed.1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert!(load_pending_handle(wallet.path()).unwrap().is_none());

        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sponsored_fee_voucher_signs_verifies_and_enforces_expiry_and_rpc_221_222() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr-fee-sponsor-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let sponsor_wallet = WalletFile::new(dir.join("sponsor.wallet"));
        save_wallet_seed(&sponsor_wallet, &[0x73; 32]).unwrap();
        let beneficiary_wallet = WalletFile::new(dir.join("beneficiary.wallet"));
        save_wallet_seed(&beneficiary_wallet, &[0x74; 32]).unwrap();
        let beneficiary =
            crate::key_change::cli_active_account_address(&beneficiary_wallet).unwrap();

        let max_fee = Amount::from_credits(10).unwrap();
        let voucher =
            cli_issue_fee_sponsorship(&sponsor_wallet, beneficiary, max_fee, 2_000).unwrap();
        let uri = voucher.to_uri();
        assert!(uri.starts_with(SPONSOR_VOUCHER_PREFIX));

        assert!(verify_fee_sponsorship(&voucher, 1_999));
        assert!(verify_fee_sponsorship(&voucher, 2_000));
        // Expired:
        assert!(!verify_fee_sponsorship(&voucher, 2_001));

        // Tampering with expires_unix MUST invalidate signature (`16 H-05`):
        let mut bumped_expiry = voucher.clone();
        bumped_expiry.expires_unix = u64::MAX;
        assert!(!verify_fee_sponsorship(&bumped_expiry, 2_001));
        assert!(!verify_fee_sponsorship(&bumped_expiry, 1_500));

        // Tampering with max_fee_bits or beneficiary invalidates signature:
        let mut wrong_fee = voucher.clone();
        wrong_fee.max_fee_bits += 1;
        assert!(!verify_fee_sponsorship(&wrong_fee, 1_500));

        let mut wrong_ben = voucher.clone();
        wrong_ben.beneficiary = Address::from_bytes([0xCD; 32]);
        assert!(!verify_fee_sponsorship(&wrong_ben, 1_500));

        // End-to-end RPC 221 (`SponsoredRegisterAccount`) & RPC 222 (`SponsoredRegisterOrTransferHandle`)
        let mut ep = DatagramEndpoint::bind_loopback(0xa392, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::SponsoredRegisterAccount {
                        address,
                        sponsor_voucher_bytes,
                        daily_limit,
                        ..
                    } => {
                        let decoded =
                            SponsoredFeeVoucherWire::decode(&sponsor_voucher_bytes).unwrap();
                        assert_eq!(decoded.beneficiary, address);
                        assert!(decoded.verify(&cli_chain(), 1_500));
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::ZERO,
                            nonce: 0,
                            daily_limit,
                        }
                    }
                    NodeRpcRequest::SponsoredRegisterOrTransferHandle {
                        tx_id,
                        normalized_name,
                        actor,
                        fee,
                        sponsor_voucher_bytes,
                        ..
                    } => {
                        let decoded =
                            SponsoredFeeVoucherWire::decode(&sponsor_voucher_bytes).unwrap();
                        assert_eq!(decoded.beneficiary, actor);
                        assert!(decoded.verify(&cli_chain(), 1_500));
                        assert_eq!(normalized_name, "newbie");
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: fee,
                            new_state_root: Hash32::ZERO,
                            message: "sponsored handle registered".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let (reg_addr, reg_resp) =
            cli_sponsored_register_account(&beneficiary_wallet, &uri, None, node_addr).unwrap();
        assert_eq!(reg_addr, beneficiary);
        assert!(matches!(
            reg_resp,
            NodeRpcResponse::AccountInfo { found: true, .. }
        ));

        let (handle_str, h_resp) = cli_sponsored_register_handle(
            &beneficiary_wallet,
            "@newbie.xcr",
            &uri,
            Some(Amount::from_credits(1).unwrap()),
            node_addr,
        )
        .unwrap();
        assert_eq!(handle_str, "@newbie.xcr");
        assert!(matches!(
            h_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_device_pairing_v2_defaults_to_scoped_grant_and_supports_full_seed_migration() {
        let dir = std::env::temp_dir().join(format!("xcr-wallet-pair-v2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let existing = WalletFile::new(dir.join("desktop.wallet"));
        let orig_master = [0x6B; 32];
        save_wallet_seed(&existing, &orig_master).unwrap();
        let expected_sender =
            xcr_sdk::account_keypair(&crate::wallet_file::cli_keys_seed(&orig_master)).address();

        // 1. Default pairing issues a revocable scoped `LimitedKeyGrant`, NEVER exposing root seed!
        let phone_receiver = DevicePairingReceiver::new();
        let req_uri = phone_receiver.request_uri();
        let req_words = phone_receiver.verification_words().to_owned();
        let approved =
            cli_approve_device_pairing(&existing, &req_uri, &req_words, Some("@sam.xcr")).unwrap();

        let phone_wallet = WalletFile::new(dir.join("phone_scoped.wallet"));
        let completed = cli_complete_device_pairing_into_wallet(
            phone_receiver,
            &approved.bundle_uri,
            &approved.confirmation_words,
            Some(&expected_sender),
            &phone_wallet,
        )
        .unwrap();
        assert_eq!(completed.handle_hint.as_deref(), Some("@sam.xcr"));
        assert_eq!(completed.sender_address, expected_sender);
        assert!(matches!(
            completed.kind,
            CompletedWalletPairingKind::ScopedDeviceGrant { .. }
        ));
        assert_ne!(
            crate::wallet_file::load_master_seed(&phone_wallet).unwrap(),
            orig_master,
            "default companion pairing must NOT export root master seed"
        );

        // 2. Wrong confirmation SAS words MUST be rejected (`C-29a` MITM defense).
        let mitm_receiver = DevicePairingReceiver::new();
        let mitm_approved = cli_approve_device_pairing(
            &existing,
            &mitm_receiver.request_uri(),
            mitm_receiver.verification_words(),
            None,
        )
        .unwrap();
        let bad_wallet = WalletFile::new(dir.join("phone_bad_sas.wallet"));
        assert!(
            cli_complete_device_pairing_into_wallet(
                mitm_receiver,
                &mitm_approved.bundle_uri,
                "abandon abandon abandon abandon abandon abandon",
                Some(&expected_sender),
                &bad_wallet,
            )
            .is_err()
        );
        assert!(!bad_wallet.path().exists());

        // 3. Explicit full-seed migration transfers the exact master seed when opted in.
        let migrate_receiver = DevicePairingReceiver::new();
        let migrate_approved = cli_approve_device_pairing_full_seed(
            &existing,
            &migrate_receiver.request_uri(),
            migrate_receiver.verification_words(),
            Some("@sam.xcr"),
        )
        .unwrap();
        let migrated_wallet = WalletFile::new(dir.join("phone_full.wallet"));
        let migrated = cli_complete_device_pairing_into_wallet(
            migrate_receiver,
            &migrate_approved.bundle_uri,
            &migrate_approved.confirmation_words,
            Some(&expected_sender),
            &migrated_wallet,
        )
        .unwrap();
        assert_eq!(migrated.kind, CompletedWalletPairingKind::FullMasterSeed);
        assert_eq!(
            crate::wallet_file::load_master_seed(&migrated_wallet).unwrap(),
            orig_master
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_09_rotated_account_device_pairing_signs_limited_grant_with_active_rotated_key() {
        use xcr_contracts::key_rotation::{AccountKeys, KeyRecord};
        use xcr_crypto::SignatureScheme;
        use xcr_sdk::RotatedAccountBinding;

        let dir = std::env::temp_dir().join(format!(
            "xcr-wallet-pair-rotated-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let rotated_wallet = WalletFile::new(dir.join("rotated.wallet"));
        let master = [0x9C; 32];
        save_wallet_seed(&rotated_wallet, &master).unwrap();
        let net_seed = crate::wallet_file::cli_keys_seed(&master);

        // Rotate the wallet to HybridMlDsa87 bound to a distinct canonical account address.
        let canonical_account = Address::from_bytes([0x44; 32]);
        let active_kp =
            xcr_sdk::account_keypair_for_scheme(&net_seed, SignatureScheme::HybridMlDsa87).unwrap();
        let active_pk = active_kp.public_key();
        let revoked_genesis_pk = xcr_sdk::account_keypair(&net_seed).public_key();
        assert_ne!(active_pk, revoked_genesis_pk);

        crate::key_change::save_rotated_account_binding(
            rotated_wallet.path(),
            &RotatedAccountBinding {
                account_address: canonical_account,
                active_scheme: SignatureScheme::HybridMlDsa87,
                generation: 2,
            },
        )
        .unwrap();

        let phone_receiver = DevicePairingReceiver::new();
        let approved = cli_approve_device_pairing_with_grant(
            &rotated_wallet,
            &phone_receiver.request_uri(),
            phone_receiver.verification_words(),
            Amount::from_credits(10).unwrap(),
            None,
            1_950_000_000,
            Some("@rotated.xcr"),
        )
        .unwrap();

        let phone_wallet = WalletFile::new(dir.join("phone_from_rotated.wallet"));
        let completed = cli_complete_device_pairing_into_wallet(
            phone_receiver,
            &approved.bundle_uri,
            &approved.confirmation_words,
            None,
            &phone_wallet,
        )
        .unwrap();
        let CompletedWalletPairingKind::ScopedDeviceGrant { grant_uri } = completed.kind else {
            panic!("expected ScopedDeviceGrant");
        };
        // Must NOT verify under stateless `NotRotated` (proving revoked genesis key was NOT used).
        assert!(LimitedKeyGrant::from_uri(&cli_chain(), &grant_uri).is_none());

        struct RotatedKeys(Address, xcr_crypto::PublicKey);
        impl AccountKeys for RotatedKeys {
            fn key_record(&self, account: &Address) -> Option<KeyRecord> {
                (*account == self.0).then_some(KeyRecord {
                    generation: 2,
                    active_pubkey: self.1,
                    escape_root: None,
                    escape_signed_only: false,
                })
            }
        }
        let ledger_keys = RotatedKeys(canonical_account, active_pk);
        let raw_grant = xcr_sdk::hex_decode(
            grant_uri
                .trim()
                .strip_prefix(LimitedKeyGrant::PREFIX)
                .expect("xcrlimitkey1_ prefix"),
        )
        .expect("hex grant bytes");
        let grant = LimitedKeyGrant::from_bytes_in(&ledger_keys, &cli_chain(), &raw_grant)
            .expect("rotated-account pairing grant MUST verify against ledger active KeyRecord");

        // Grant MUST target the canonical rotated account AND be signed by the rotated HybridMlDsa87
        // key (NOT the revoked genesis Hybrid65 key)!
        assert_eq!(grant.owner, canonical_account);
        assert_eq!(grant.owner_pubkey, active_pk);
        assert_ne!(grant.owner_pubkey, revoked_genesis_pk);
        assert!(grant.verify_grant_in(&ledger_keys, &cli_chain()));
        assert!(!grant.verify_grant(&cli_chain()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_09_rotated_account_limited_key_grant_signs_with_active_rotated_key_in_memory() {
        use xcr_contracts::key_rotation::{AccountKeys, KeyRecord};
        use xcr_crypto::SignatureScheme;

        let net_seed = [0x9Du8; 32];
        let canonical_account = Address::from_bytes([0x55; 32]);
        let mut active_kp =
            xcr_sdk::account_keypair_for_scheme(&net_seed, SignatureScheme::HybridMlDsa87).unwrap();
        let active_pk = active_kp.public_key();
        let revoked_genesis_pk = xcr_sdk::account_keypair(&net_seed).public_key();
        assert_ne!(active_pk, revoked_genesis_pk);

        let grant = LimitedKeyGrant::issue_for_account(
            &cli_chain(),
            canonical_account,
            &mut active_kp,
            Amount::from_credits(10).unwrap(),
            None,
            1_950_000_000,
            [0x31; 32],
        )
        .unwrap();
        let receiver = DevicePairingReceiver::new();
        let approved = approve_device_pairing_with_grant(
            &receiver.request_uri(),
            receiver.verification_words(),
            &mut active_kp,
            ZeroizingSeed::new([0x72; 32]),
            &grant,
            Some("@rotated.xcr"),
        )
        .unwrap();
        let completed = receiver
            .complete(&approved.bundle_uri, &approved.confirmation_words, None)
            .unwrap();
        let PairingPayload::ScopedDeviceGrant {
            ref grant_bytes, ..
        } = completed.payload
        else {
            panic!("expected ScopedDeviceGrant");
        };
        let grant_uri = String::from_utf8(grant_bytes.clone()).unwrap();
        // Stateless `NotRotated` MUST fail (proving revoked genesis key was NOT used).
        assert!(LimitedKeyGrant::from_uri(&cli_chain(), &grant_uri).is_none());

        struct RotatedKeys(Address, xcr_crypto::PublicKey);
        impl AccountKeys for RotatedKeys {
            fn key_record(&self, account: &Address) -> Option<KeyRecord> {
                (*account == self.0).then_some(KeyRecord {
                    generation: 2,
                    active_pubkey: self.1,
                    escape_root: None,
                    escape_signed_only: false,
                })
            }
        }
        let ledger_keys = RotatedKeys(canonical_account, active_pk);
        let raw_grant = xcr_sdk::hex_decode(
            grant_uri
                .trim()
                .strip_prefix(LimitedKeyGrant::PREFIX)
                .unwrap(),
        )
        .unwrap();
        let decoded = LimitedKeyGrant::from_bytes_in(&ledger_keys, &cli_chain(), &raw_grant)
            .expect("rotated-account pairing grant MUST verify against ledger active KeyRecord");
        assert_eq!(decoded.owner, canonical_account);
        assert_eq!(decoded.owner_pubkey, active_pk);
        assert_ne!(decoded.owner_pubkey, revoked_genesis_pk);
    }

    #[test]
    fn md18_rotated_slh_dsa_256s_sponsor_handle_weight_fee_and_pairing_pin_plus_sidecar_wipe() {
        use xcr_crypto::SignatureScheme;
        use xcr_sdk::RotatedAccountBinding;

        let dir = std::env::temp_dir().join(format!(
            "xcr_md18_hi32_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let sponsor_wallet = WalletFile::new(dir.join("sponsor.wallet"));
        let sponsor_master = [0x88; 32];
        save_wallet_seed(&sponsor_wallet, &sponsor_master).unwrap();
        let sponsor_net_seed = load_wallet_seed_with_role_zeroizing(&sponsor_wallet)
            .unwrap()
            .0;
        let canonical_sponsor = xcr_sdk::account_keypair(sponsor_net_seed.as_bytes()).address();
        let slh_sponsor_kp = xcr_sdk::account_keypair_for_scheme(
            sponsor_net_seed.as_bytes(),
            SignatureScheme::SlhDsa256s,
        )
        .unwrap();
        let slh_sponsor_addr = slh_sponsor_kp.address();
        assert_ne!(canonical_sponsor, slh_sponsor_addr);
        crate::key_change::save_rotated_account_binding(
            sponsor_wallet.path(),
            &RotatedAccountBinding {
                account_address: canonical_sponsor,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 2,
            },
        )
        .unwrap();

        let mut actor_kp =
            xcr_sdk::account_keypair_for_scheme(&[0x99; 32], SignatureScheme::SlhDsa256s).unwrap();
        let actor_addr = Address::from_bytes([0x44; 32]);

        // 1. `verify_covered_fee` accepts rotated SLH-DSA-256s sponsor (and rejects tampered sig).
        let tx_id = Hash32([0x5a; 32]);
        let max_fee = Amount::from_credits(1_000).unwrap();
        let mut sponsor_signer = slh_sponsor_kp;
        let cov_digest = covered_fee_digest(&cli_chain(), &tx_id, max_fee);
        let cov_sig = xcr_sdk::sign_self_contained(&mut sponsor_signer, cov_digest.as_bytes());
        assert!(verify_covered_fee(
            &cli_chain(),
            &canonical_sponsor,
            &sponsor_signer.public_key(),
            &tx_id,
            max_fee,
            &cov_sig,
        ));
        let mut bad_sig = cov_sig.clone();
        bad_sig[0] ^= 0xff;
        assert!(!verify_covered_fee(
            &cli_chain(),
            &canonical_sponsor,
            &sponsor_signer.public_key(),
            &tx_id,
            max_fee,
            &bad_sig,
        ));

        // 2. `cli_issue_fee_sponsorship` + `verify_fee_sponsorship` succeed for rotated SLH-DSA-256s sponsor.
        let now = 1_900_000_000u64;
        let voucher =
            cli_issue_fee_sponsorship(&sponsor_wallet, actor_addr, max_fee, now + 3_600).unwrap();
        assert_eq!(voucher.sponsor, canonical_sponsor);
        assert_eq!(voucher.sponsor_pubkey.scheme, SignatureScheme::SlhDsa256s);
        assert!(verify_fee_sponsorship(&voucher, now));
        assert!(!verify_fee_sponsorship(&voucher, now + 3_601));

        // 3. `build_sponsored_register_handle_request` wraps fee with `build_weight_fee_request`
        //    so ~60 KB combined SLH-DSA-256s beneficiary + SLH-DSA-256s sponsor voucher pays full
        //    consensus weight fee, and fails if voucher.max_fee_bits only covers the unweighted base!
        let stealth_uri = xcr_sdk::stealth_keypair(&[0x99; 32])
            .meta_address()
            .to_uri();
        let handle_base_fee =
            xcr_contracts::handles::handle_registration_fee_at("alice", 0, 0, 0).unwrap();
        // Elevated per-unit base_fee_bits ensures weight-scaled fee strictly exceeds handle_base_fee.
        let elevated_unit_fee_bits = handle_base_fee.bits();
        let (formatted, req) = build_sponsored_register_handle_request(
            &cli_chain(),
            actor_addr,
            &mut actor_kp,
            "alice",
            &stealth_uri,
            &voucher,
            elevated_unit_fee_bits,
            handle_base_fee,
            [0x12; 16],
        )
        .unwrap();
        assert_eq!(formatted, "@alice.xcr");
        let NodeRpcRequest::SponsoredRegisterOrTransferHandle { fee, .. } = &req else {
            panic!("expected SponsoredRegisterOrTransferHandle");
        };
        let required_weight_fee = crate::helpers::weight_scaled_fee(elevated_unit_fee_bits, &req);
        assert!(
            fee.bits() >= required_weight_fee.bits() && fee.bits() > handle_base_fee.bits(),
            "SLH-DSA-256s sponsored handle registration must pay weight-scaled fee ({} vs {})",
            fee.bits(),
            required_weight_fee.bits()
        );
        // Voucher covering only unweighted `handle_base_fee` MUST be rejected after weight scaling!
        let tiny_voucher =
            cli_issue_fee_sponsorship(&sponsor_wallet, actor_addr, handle_base_fee, now + 3_600)
                .unwrap();
        assert!(
            build_sponsored_register_handle_request(
                &cli_chain(),
                actor_addr,
                &mut actor_kp,
                "alice",
                &stealth_uri,
                &tiny_voucher,
                elevated_unit_fee_bits,
                handle_base_fee,
                [0x13; 16],
            )
            .is_err()
        );

        // 4. `cli_complete_device_pairing_into_wallet` pins EITHER canonical rotated address OR
        //    active SLH-DSA-256s signing address, rejects mismatched pins without touching disk,
        //    and wipes stale sidecars (`HI-32`) on completion!
        let target_wallet = WalletFile::new(dir.join("companion.wallet"));
        let stale_pooltarget = crate::private_default::pool_target_path(target_wallet.path());
        let stale_binding = crate::key_change::account_binding_path(target_wallet.path());
        let stale_balance = cli_sidecar_path(target_wallet.path(), "balance");
        for p in [&stale_pooltarget, &stale_binding, &stale_balance] {
            xcr_sdk::owner_only::write_owner_only_file(p, b"stale").unwrap();
        }

        // Wrong pin MUST fail closed and preserve target sidecars untouched.
        let recv_bad = DevicePairingReceiver::new();
        let approved_bad = cli_approve_device_pairing(
            &sponsor_wallet,
            &recv_bad.request_uri(),
            recv_bad.verification_words(),
            Some("@sponsor.xcr"),
        )
        .unwrap();
        let wrong_pin = Address::from_bytes([0xee; 32]);
        assert_eq!(
            cli_complete_device_pairing_into_wallet(
                recv_bad,
                &approved_bad.bundle_uri,
                &approved_bad.confirmation_words,
                Some(&wrong_pin),
                &target_wallet,
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(stale_pooltarget.exists());

        // Pinning canonical rotated address WITHOUT on-chain verification or expected pubkey MUST
        // FAIL CLOSED (`RB2-H2`) and preserve stale sidecars untouched!
        let recv_unverified = DevicePairingReceiver::new();
        let approved_unverified = cli_approve_device_pairing(
            &sponsor_wallet,
            &recv_unverified.request_uri(),
            recv_unverified.verification_words(),
            Some("@sponsor.xcr"),
        )
        .unwrap();
        let unverified_err = cli_complete_device_pairing_into_wallet(
            recv_unverified,
            &approved_unverified.bundle_uri,
            &approved_unverified.confirmation_words,
            Some(&canonical_sponsor),
            &target_wallet,
        )
        .unwrap_err();
        assert_eq!(unverified_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(unverified_err.to_string().contains("--node"));
        assert!(stale_pooltarget.exists());
        assert!(stale_binding.exists());
        assert!(stale_balance.exists());

        // Pinning canonical rotated address WITH authenticated on-chain `GetKeyRecord` succeeds
        // AND wipes stale sidecars!
        let slh_sponsor_pk = sponsor_signer.public_key();
        let mut key_node =
            DatagramEndpoint::bind_loopback(0xa409, Duration::from_millis(100)).unwrap();
        let key_node_addr = key_node.local_addr();
        let stop_node = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_node_bg = Arc::clone(&stop_node);
        let key_srv = thread::spawn(move || {
            while !stop_node_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = key_node.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                if let NodeRpcRequest::GetKeyRecord { account } = req {
                    let resp = NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: (account == canonical_sponsor).then_some(
                            xcr_contracts::key_rotation::KeyRecord {
                                generation: 2,
                                active_pubkey: slh_sponsor_pk,
                                escape_root: None,
                                escape_signed_only: false,
                            },
                        ),
                    };
                    let _ =
                        key_node.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        let recv_canon = DevicePairingReceiver::new();
        let approved_canon = cli_approve_device_pairing(
            &sponsor_wallet,
            &recv_canon.request_uri(),
            recv_canon.verification_words(),
            Some("@sponsor.xcr"),
        )
        .unwrap();
        let done_canon = cli_complete_device_pairing_into_wallet_verified(
            recv_canon,
            &approved_canon.bundle_uri,
            &approved_canon.confirmation_words,
            Some(&canonical_sponsor),
            None,
            Some(key_node_addr),
            &target_wallet,
        )
        .unwrap();
        assert_eq!(done_canon.sender_address, canonical_sponsor);
        assert!(
            !stale_pooltarget.exists(),
            "HI-32: pairing must wipe .pooltarget"
        );
        assert!(
            !stale_binding.exists(),
            "HI-32: pairing must wipe .accountbinding"
        );
        assert!(!stale_balance.exists(), "HI-32: pairing must wipe .balance");
        stop_node.store(true, Ordering::Relaxed);
        key_srv.join().unwrap();

        // Pinning canonical rotated address with explicit caller-supplied `expected_sender_pubkey`
        // also succeeds!
        let target_wallet_pk = WalletFile::new(dir.join("companion_pk.wallet"));
        let recv_pk = DevicePairingReceiver::new();
        let approved_pk = cli_approve_device_pairing(
            &sponsor_wallet,
            &recv_pk.request_uri(),
            recv_pk.verification_words(),
            None,
        )
        .unwrap();
        let done_pk = cli_complete_device_pairing_into_wallet_verified(
            recv_pk,
            &approved_pk.bundle_uri,
            &approved_pk.confirmation_words,
            Some(&canonical_sponsor),
            Some(&slh_sponsor_pk),
            None,
            &target_wallet_pk,
        )
        .unwrap();
        assert_eq!(done_pk.sender_address, canonical_sponsor);

        // Pinning active SLH-DSA-256s signing address directly also succeeds!
        let target_wallet2 = WalletFile::new(dir.join("companion2.wallet"));
        let recv_active = DevicePairingReceiver::new();
        let approved_active = cli_approve_device_pairing(
            &sponsor_wallet,
            &recv_active.request_uri(),
            recv_active.verification_words(),
            None,
        )
        .unwrap();
        let done_active = cli_complete_device_pairing_into_wallet(
            recv_active,
            &approved_active.bundle_uri,
            &approved_active.confirmation_words,
            Some(&slh_sponsor_addr),
            &target_wallet2,
        )
        .unwrap();
        assert_eq!(done_active.sender_address, slh_sponsor_addr);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_h2_attacker_forged_scoped_grant_for_victim_rejected_without_wiping_sidecars() {
        use xcr_crypto::SignatureScheme;

        let dir = std::env::temp_dir().join(format!(
            "xcr_rb2_h2_pairing_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let victim_addr = xcr_sdk::account_keypair(&[0x51; 32]).address();
        let victim_real_rotated_pk =
            xcr_sdk::account_keypair_for_scheme(&[0x51; 32], SignatureScheme::SlhDsa256s)
                .unwrap()
                .public_key();
        let mut evil_kp =
            xcr_sdk::account_keypair_for_scheme(&[0xEE; 32], SignatureScheme::SlhDsa256s).unwrap();
        assert_ne!(evil_kp.public_key(), victim_real_rotated_pk);

        // Attacker crafts a `ScopedDeviceGrant` claiming `owner = victim_addr` signed by `k_evil`.
        let forged_grant = LimitedKeyGrant::issue_for_account(
            &cli_chain(),
            victim_addr,
            &mut evil_kp,
            Amount::from_credits(50).unwrap(),
            None,
            1_950_000_000,
            [0x42; 32],
        )
        .unwrap();

        let target_wallet = WalletFile::new(dir.join("target.wallet"));
        let existing_sidecar = crate::private_default::pool_target_path(target_wallet.path());
        let existing_binding = crate::key_change::account_binding_path(target_wallet.path());
        xcr_sdk::owner_only::write_owner_only_file(&existing_sidecar, b"keep-me").unwrap();
        xcr_sdk::owner_only::write_owner_only_file(&existing_binding, b"keep-binding").unwrap();

        // 1. Offline pairing with pinned `expected_sender_address = Some(&victim_addr)` MUST FAIL
        //    CLOSED and MUST NOT wipe existing sidecars!
        let recv1 = DevicePairingReceiver::new();
        let approved1 = approve_device_pairing_with_grant(
            &recv1.request_uri(),
            recv1.verification_words(),
            &mut evil_kp,
            ZeroizingSeed::new([0x77; 32]),
            &forged_grant,
            Some("@victim.xcr"),
        )
        .unwrap();
        let err1 = cli_complete_device_pairing_into_wallet(
            recv1,
            &approved1.bundle_uri,
            &approved1.confirmation_words,
            Some(&victim_addr),
            &target_wallet,
        )
        .unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            existing_sidecar.exists(),
            "must not wipe sidecars on failure"
        );
        assert!(
            existing_binding.exists(),
            "must not wipe binding on failure"
        );
        assert!(!target_wallet.path().exists());

        // 2. Online pairing against node holding victim's real `KeyRecord` ALSO rejects `k_evil`
        //    and leaves sidecars untouched!
        let mut node = DatagramEndpoint::bind_loopback(0xa40a, Duration::from_millis(100)).unwrap();
        let node_addr = node.local_addr();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = node.recv_packet() else {
                    continue;
                };
                if let Some(NodeRpcRequest::GetKeyRecord { account }) =
                    NodeRpcRequest::decode(&pkt.frame.payload)
                {
                    let resp = NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: (account == victim_addr).then_some(
                            xcr_contracts::key_rotation::KeyRecord {
                                generation: 1,
                                active_pubkey: victim_real_rotated_pk,
                                escape_root: None,
                                escape_signed_only: false,
                            },
                        ),
                    };
                    let _ = node.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        let recv2 = DevicePairingReceiver::new();
        let approved2 = approve_device_pairing_with_grant(
            &recv2.request_uri(),
            recv2.verification_words(),
            &mut evil_kp,
            ZeroizingSeed::new([0x78; 32]),
            &forged_grant,
            None,
        )
        .unwrap();
        let err2 = cli_complete_device_pairing_into_wallet_verified(
            recv2,
            &approved2.bundle_uri,
            &approved2.confirmation_words,
            Some(&victim_addr),
            None,
            Some(node_addr),
            &target_wallet,
        )
        .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied);
        assert!(existing_sidecar.exists());
        assert!(existing_binding.exists());
        assert!(!target_wallet.path().exists());

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
