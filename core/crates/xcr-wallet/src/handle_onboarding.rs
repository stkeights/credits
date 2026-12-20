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
    verify_address_sig(sponsor_pubkey, sponsor, &digest, signature_bytes)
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
/// `nonce` via [`SponsoredFeeVoucherWire::verify`]; `IFR-06`, `16 H-05`).
pub fn verify_fee_sponsorship(voucher: &SponsoredFeeVoucher, now_unix: u64) -> bool {
    voucher.expires_unix != 0 && voucher.verify(&cli_chain(), now_unix)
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
    let limit = daily_limit.unwrap_or(DEFAULT_ACCOUNT_DAILY_LIMIT);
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

/// Registers `@name.xcr` on-chain for `beneficiary_wallet` with fee paid by a sponsor-signed
/// `xcrsponsor1:` [`SponsoredFeeVoucherWire`] (`NodeRpcRequest::SponsoredRegisterOrTransferHandle`,
/// tag `222`, `IFR-06`).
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
    let fee = match fee_override {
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
    if fee.bits() > voucher.max_fee_bits {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "handle fee ({} bits) exceeds sponsor voucher max_fee_bits ({})",
                fee.bits(),
                voucher.max_fee_bits
            ),
        ));
    }
    let sponsor_voucher_bytes = voucher
        .try_encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let stealth_uri = xcr_sdk::stealth_keypair(seed.as_bytes())
        .meta_address()
        .to_uri();
    let salt = random_handle_register_salt();
    let (norm_signed, signed_actor, actor_pubkey, signed_fee, tx_id, signature_bytes) =
        sign_handle_register_with_keypair_and_fee(
            &cli_chain(),
            actor,
            &mut kp,
            &norm,
            &stealth_uri,
            fee,
            salt,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm_signed.clone(),
            actor: signed_actor,
            actor_pubkey,
            target_owner: signed_actor,
            stealth_uri,
            fee: signed_fee,
            salt,
            signature_bytes,
            sponsor_voucher_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm_signed), resp))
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
    let (_, mut sender_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(source_wallet.path()),
        net_seed.as_bytes(),
    );
    let mut subkey_raw = os_random_32();
    let mut grant_entropy = os_random_32();
    let grant = LimitedKeyGrant::issue(
        &cli_chain(),
        net_seed.as_bytes(),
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
/// the new device (`C-29a`), consuming `receiver` by value so its ephemeral decapsulation key is
/// zeroized immediately.
///
/// Verifies `confirmation_words` (6-word mutual SAS shown on the approving device), AEAD tag,
/// sender PQ signature, and optional `expected_sender_address` pinning, rejecting V1 bundles.
pub fn cli_complete_device_pairing_into_wallet(
    receiver: DevicePairingReceiver,
    bundle_uri: &str,
    confirmation_words: &str,
    expected_sender_address: Option<&Address>,
    target_wallet: &WalletFile,
) -> io::Result<CompletedWalletPairing> {
    let completed = receiver
        .complete(bundle_uri, confirmation_words, expected_sender_address)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let sender_address = completed.sender_pubkey.to_address();
    let kind = match completed.payload {
        PairingPayload::FullMasterSeed(ref master_seed) => {
            save_wallet_seed(target_wallet, master_seed.as_bytes())?;
            CompletedWalletPairingKind::FullMasterSeed
        }
        PairingPayload::ScopedDeviceGrant {
            ref device_subkey_seed,
            ref grant_bytes,
        } => {
            let grant_uri = String::from_utf8(grant_bytes.clone()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "paired scoped device grant is not valid UTF-8",
                )
            })?;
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
        sender_address,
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
        fs::create_dir_all(&dir).unwrap();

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
        fs::create_dir_all(&dir).unwrap();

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
        fs::create_dir_all(&dir).unwrap();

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
}
