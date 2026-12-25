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

//! Balance and ordinary payments: sending with a range proof and resolving who a recipient is.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{
    Scalar, StealthMetaAddress, StealthOutput, derive_stealth_output_with_memo_key, domain_hash,
    os_random_32, seal_stealth_memo_v2, zeroize_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, Transaction, TransactionKind};
use xcr_sdk::{
    EncryptedActivityLog, HandleLookup, LocalHandleBook, RotatedAccountBinding,
    resolve_stealth_target_for_network,
};

/// Maximum `AnnounceStealthOutputV3` RPC attempts after a `FastTransfer` settles (`[S5-H6]`).
const ANNOUNCE_STEALTH_MAX_ATTEMPTS: usize = 3;
const ANNOUNCE_STEALTH_TIMEOUT: Duration = Duration::from_millis(2_500);

/// Announces a settled stealth output (`AnnounceStealthOutputV3`) with retries and explicit
/// `AckStealthAnnounce` confirmation (`[S5-H6]`). Never silently swallows failures: returns an
/// error carrying `tx_id` and `one_time_address` if every attempt fails so recipient funds are
/// never silently left unannounced.
pub fn announce_stealth_output_with_retry(
    node_addr: SocketAddr,
    output_bytes: Vec<u8>,
    encrypted_memo: Vec<u8>,
    tx_id: Hash32,
    one_time_address: Address,
) -> io::Result<()> {
    let req = NodeRpcRequest::AnnounceStealthOutputV3 {
        output_bytes,
        encrypted_memo,
    };
    let mut last_err = String::from("no response");
    for attempt in 0..ANNOUNCE_STEALTH_MAX_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(150 * attempt as u64));
        }
        match rpc_call(node_addr, &req, ANNOUNCE_STEALTH_TIMEOUT) {
            Ok(NodeRpcResponse::AckStealthAnnounce) => return Ok(()),
            Ok(NodeRpcResponse::Error(msg)) => {
                last_err = format!("node rejected announcement: {msg}");
            }
            Ok(other) => {
                last_err = format!("unexpected announcement reply: {other:?}");
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(io::Error::other(format!(
        "payment {tx_id} settled to stealth output {}, but AnnounceStealthOutputV3 failed after {ANNOUNCE_STEALTH_MAX_ATTEMPTS} attempts ({last_err}); re-announce stealth output before resending",
        one_time_address.short_hex(),
    )))
}

/// Explicitly re-announces a previously derived stealth output (`AnnounceStealthOutputV3`) to
/// `node_addr`, confirming `AckStealthAnnounce` (`[S5-H6]`).
pub fn cli_reannounce_stealth_output(
    node_addr: SocketAddr,
    output_bytes: Vec<u8>,
    encrypted_memo: Vec<u8>,
) -> io::Result<()> {
    let parsed = StealthOutput::from_bytes(&output_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed V3 stealth output bytes",
        )
    })?;
    announce_stealth_output_with_retry(
        node_addr,
        output_bytes,
        encrypted_memo,
        Hash32::ZERO,
        parsed.one_time_address,
    )
}

/// Replays every durably journaled pending `AnnounceStealthOutputV3` payload stored beside
/// `wallet_path` (isolated by `SlotRole`), pruning each entry ONLY after explicit
/// `AckStealthAnnounce` confirmation.
pub fn cli_replay_pending_stealth_announcements(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<usize> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let outbox_path = crate::wallet_file::cli_sidecar_path_for_role(
        wallet_path.path(),
        master.as_bytes(),
        role,
        "stealthoutbox",
    );
    crate::stealth_sync_engine::replay_pending_stealth_announcements_at(
        &outbox_path,
        master.as_bytes(),
        node_addr,
    )
}

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed_with_role_zeroizing};

/// Queries the live `Account` balance and `nonce` for `wallet_path` from `node_addr`, honoring
/// any persisted rotated-account binding (`<wallet>.accountbinding`, `C-30b`, `[S5-E5]`).
pub fn cli_get_balance(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((address, resp))
}

/// Builds a signed 1-RTT `FastTransfer` + **672-byte 64-bit Logarithmic Bulletproof**,
/// sends it over UDP to `node_addr`, and returns the finalized WAL receipt.
pub fn cli_send_bulletproof_payment(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_send_bulletproof_payment_with_memo(wallet_path, recipient_tag, amount, fee, "", node_addr)
}

/// Reconciles an optional payment-request URI amount against an explicit caller-supplied amount.
/// If BOTH are non-zero and differ, refuses with `InvalidInput` instead of letting an untrusted
/// URI silently override the amount the caller explicitly specified.
pub(crate) fn reconcile_uri_amount(
    uri_amount: Option<Amount>,
    explicit_amount: Amount,
) -> io::Result<Amount> {
    match uri_amount.filter(|a| !a.is_zero()) {
        Some(uri_amt) if !explicit_amount.is_zero() && uri_amt != explicit_amount => {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "payment link asks for {}, which conflicts with the explicit amount {}; remove one or make them match",
                    uri_amt.format_display(),
                    explicit_amount.format_display(),
                ),
            ))
        }
        Some(uri_amt) => Ok(uri_amt),
        None => Ok(explicit_amount),
    }
}

/// Resolves a recipient to a stealth address via [`xcr_sdk::resolve_stealth_target_for_network`],
/// the one resolver every wallet shares, supplying the wallet's saved contacts, active chain ID,
/// and an on-chain `@handle` lookup against `node_addr`.
///
/// Unrecognised text is an error (`InvalidInput`); it is never hashed into an address. Public
/// `address:…` / raw-hex accounts are paid with `pay-free` ([`crate::free_transfers::cli_free_transfer_with_seed`]).
pub fn resolve_recipient_destination(
    wallet_path: Option<&Path>,
    recipient_str: &str,
    node_addr: SocketAddr,
) -> io::Result<(StealthMetaAddress, Option<Amount>, Option<String>)> {
    let contacts = wallet_path.map(|wp| LocalHandleBook::load(&cli_sidecar_path(wp, "aliases")));
    let mut lookup = |name: &str| lookup_onchain_handle_with_pins(wallet_path, name, node_addr);
    let t = resolve_stealth_target_for_network(
        recipient_str,
        contacts.as_ref(),
        Some(crate::cli_chain().chain_id),
        &mut lookup,
    )?;
    Ok((t.meta, t.amount, t.memo))
}

pub(crate) fn resolve_recipient_destination_for_seed(
    seed: &[u8; 32],
    wallet_path: Option<&Path>,
    recipient_str: &str,
    node_addr: SocketAddr,
) -> io::Result<(StealthMetaAddress, Option<Amount>, Option<String>)> {
    let contacts = wallet_path.map(|wp| LocalHandleBook::load(&cli_sidecar_path(wp, "aliases")));
    let mut lookup =
        |name: &str| lookup_onchain_handle_for_seed(seed, wallet_path, name, node_addr);
    let t = resolve_stealth_target_for_network(
        recipient_str,
        contacts.as_ref(),
        Some(crate::cli_chain().chain_id),
        &mut lookup,
    )?;
    Ok((t.meta, t.amount, t.memo))
}

/// Asks a node for an on-chain `@handle`'s stealth address, or for the published address a
/// short code (`xcrsid1_`) names. Both short codes and `@handle` replies are validated before
/// returning `HandleLookup::Found`.
pub fn lookup_onchain_handle(name: &str, node_addr: SocketAddr) -> io::Result<HandleLookup> {
    lookup_onchain_handle_with_pins(None, name, node_addr)
}

/// [`lookup_onchain_handle`] with Trust-On-First-Use (`TOFU`) `@handle.xcr` key pinning against
/// `<wallet>.handlepins` whenever `wallet_path_opt` is supplied.
pub fn lookup_onchain_handle_with_pins(
    wallet_path_opt: Option<&Path>,
    name: &str,
    node_addr: SocketAddr,
) -> io::Result<HandleLookup> {
    lookup_onchain_handle_inner(None, wallet_path_opt, name, node_addr)
}

/// Like [`lookup_onchain_handle_with_pins`], also enforcing in-memory TOFU handle key pinning
/// bound to `seed` when no on-disk `<wallet>.handlepins` file is present.
pub(crate) fn lookup_onchain_handle_for_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    name: &str,
    node_addr: SocketAddr,
) -> io::Result<HandleLookup> {
    lookup_onchain_handle_inner(Some(seed), wallet_path_opt, name, node_addr)
}

fn lookup_onchain_handle_inner(
    seed_opt: Option<&[u8; 32]>,
    wallet_path_opt: Option<&Path>,
    name: &str,
    node_addr: SocketAddr,
) -> io::Result<HandleLookup> {
    if let Some(id) = xcr_crypto::parse_stealth_short_code(name) {
        return lookup_stealth_short_code(id, node_addr);
    }
    let canon = xcr_sdk::normalize_xcr_handle(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", name.trim()),
        )
    })?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: name.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    match crate::handles::validate_handle_resolution_response(&canon, resp)? {
        NodeRpcResponse::HandleResolution {
            found: true,
            owner,
            stealth_uri,
            owner_since_epoch,
            ..
        } => {
            if let Some(wp) = wallet_path_opt {
                crate::handles::check_or_record_handle_tofu_pin(
                    wp,
                    &canon,
                    &owner,
                    &stealth_uri,
                    owner_since_epoch,
                )?;
            } else if let Some(seed) = seed_opt {
                crate::handles::check_or_record_seed_handle_tofu_pin(
                    seed,
                    &canon,
                    &owner,
                    &stealth_uri,
                    owner_since_epoch,
                )?;
            } else {
                crate::handles::check_or_record_default_handle_tofu_pin(
                    &canon,
                    &owner,
                    &stealth_uri,
                    owner_since_epoch,
                )?;
            }
            Ok(HandleLookup::Found { stealth_uri })
        }
        NodeRpcResponse::HandleResolution { .. } => Ok(HandleLookup::NotFound),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Fetches a published stealth address by id. On a miss the node asks its peers, so this waits
/// briefly and asks once more before reporting it missing. Rejects any node reply whose
/// `StealthMetaAddress::id()` does not match the requested short-code hash `id`.
pub(crate) fn lookup_stealth_short_code(
    id: Hash32,
    node_addr: SocketAddr,
) -> io::Result<HandleLookup> {
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(700));
        }
        if let NodeRpcResponse::StealthAddressLookup { meta_bytes, .. } = rpc_call(
            node_addr,
            &NodeRpcRequest::LookupStealthAddress { id },
            DEFAULT_RPC_TIMEOUT,
        )? && !meta_bytes.is_empty()
        {
            let meta = StealthMetaAddress::from_bytes(&meta_bytes).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RPC returned malformed stealth meta-address bytes for short code",
                )
            })?;
            if meta.id() != id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: RPC returned stealth address failing short-code hash check",
                ));
            }
            return Ok(HandleLookup::Found {
                stealth_uri: meta.to_uri(),
            });
        }
    }
    Ok(HandleLookup::NotFound)
}

/// Builds a signed 1-RTT `FastTransfer` + `672B` Bulletproof with an optional end-to-end encrypted
/// stealth memo (`<= 64` UTF-8 bytes), supporting `xcr:` URIs and `@handle` resolution.
pub fn cli_send_bulletproof_payment_with_memo(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_bulletproof_payment_with_memo_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// In-memory seed variant of [`cli_send_bulletproof_payment_with_memo`] (`0` temporary key files).
pub fn cli_send_bulletproof_payment_with_memo_with_seed(
    seed: &[u8; 32],
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_bulletproof_payment_with_memo_inner(
        seed,
        None,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// Ephemeral seed for one fast payment. The domain label stays `XCR.CLI.EPH.V1` so this KDF is
/// not mixed up with other derivations. Fresh operating-system entropy is mixed in so two
/// payments at the same account nonce are not the same ephemeral. The recipient finds the output
/// from the ephemeral public key on the announcement, not by recomputing this seed.
fn fast_payment_ephemeral_seed(master: &[u8; 32], nonce: u64, recipient_tag: &[u8]) -> [u8; 32] {
    let mut os_ent = os_random_32();
    let seed = domain_hash(
        "XCR.CLI.EPH.V1",
        &[master, &nonce.to_le_bytes(), recipient_tag, &os_ent],
    )
    .0;
    zeroize_bytes(&mut os_ent);
    seed
}

/// `guard` is true for every payment the owner chose: it then passes the new-recipient shield's
/// gate ([`crate::recipient_shield::gate`]) before anything is signed, and a wallet opened with a duress
/// PIN raises its silent SOS about it (`crate::silent_sos::observe`). Only protocol traffic
/// goes out with it false: the co-pilot's own notes, which carry a few bits, and the silent
/// SOS's carrier and courier payments.
/// Sends a Bulletproof64 `FastTransfer` signed under an explicit [`RotatedAccountBinding`]
/// (e.g. an account rotated to `SLH-DSA-256s` `0x07`, `[S5-E5]`).
pub fn cli_send_bulletproof_payment_for_account(
    wallet_path: &WalletFile,
    binding: &RotatedAccountBinding,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_bulletproof_payment_for_binding_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        binding,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_bulletproof_payment_with_memo_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
    guard: bool,
) -> io::Result<NodeRpcResponse> {
    let (from, _, binding_opt) = match wallet_path_opt {
        Some(wp) => crate::key_change::active_account_for_wallet(Some(wp), master),
        None => crate::key_change::resolve_active_account_for_seed(master),
    };
    let binding = binding_opt.unwrap_or_else(|| RotatedAccountBinding::from_key_record(from, None));
    send_bulletproof_payment_for_binding_inner(
        master,
        wallet_path_opt,
        &binding,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        guard,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_bulletproof_payment_for_binding_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    binding: &RotatedAccountBinding,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
    guard: bool,
) -> io::Result<NodeRpcResponse> {
    // Protocol traffic is not a payment anyone was made to send: no silent SOS about it.
    let _quiet = (!guard).then(crate::silent_sos::quiet);
    let mut kp = binding.signing_keypair(master).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported active signing scheme {:?} for account",
                binding.active_scheme
            ),
        )
    })?;
    let from = binding.account_address;

    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Account is not registered on target node",
        ));
    };

    let recipient = std::str::from_utf8(recipient_tag).map_err(|_| {
        io::Error::from(xcr_sdk::ResolveError::Unrecognized(
            "<non-UTF-8 bytes>".into(),
        ))
    })?;
    let (target_meta, uri_amount, uri_memo) =
        resolve_recipient_destination_for_seed(master, wallet_path_opt, recipient, node_addr)?;
    let final_amount = reconcile_uri_amount(uri_amount, amount)?;
    let private_address = target_meta.to_uri();
    let shield_to = crate::recipient_shield::ShieldTo {
        text: Some(recipient),
        private: Some(&private_address),
        address: None,
    };
    if guard {
        crate::recipient_shield::gate(master, &shield_to, final_amount)?;
    }
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    if final_amount.bits() > u128::from(u64::MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Bulletproof64 range proof caps single stealth payments at {} (u64::MAX bits); use cli_send_compact_fast_payment_with_memo or cli_send_stealth_payment_u128 for {} transfers",
                Amount::from_bits(u128::from(u64::MAX)).format_symbolic(),
                final_amount.format_symbolic(),
            ),
        ));
    }

    let mut eph_seed = fast_payment_ephemeral_seed(master, nonce, recipient_tag);
    let derived = derive_stealth_output_with_memo_key(&target_meta, &eph_seed);
    zeroize_bytes(&mut eph_seed);
    let (stealth_out, mut stealth_tweak, mut memo_key) = derived.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "recipient stealth address has an invalid ML-KEM or X25519 key",
        )
    })?;
    zeroize_bytes(&mut stealth_tweak);

    // Blinding and proof seed come from the per-output memo key, never from `stealth_tweak`, which the
    // recipient publishes when claiming (XCR-07).
    let gamma = Scalar::hash_from_parts("XCR.CLI.BP_GAMMA.V2", &[&memo_key, &nonce.to_le_bytes()]);
    let mut bp_seed = domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
    let bp_res = BulletproofRange64::prove(final_amount, gamma, 64, &bp_seed);
    zeroize_bytes(&mut bp_seed);
    let (v_commit, bp_proof) = match bp_res {
        Some(pair) => pair,
        None => {
            zeroize_bytes(&mut memo_key);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Bulletproof prove failed",
            ));
        }
    };
    let bp_bytes = bp_proof.to_bytes();
    debug_assert_eq!(bp_bytes.len(), BulletproofRange64::SERIALIZED_SIZE_64BIT);

    let commitment_hash = xcr_sdk::fast_transfer_commit_tag(&v_commit.to_bytes());
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount: final_amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let expires_epoch = match crate::cli_fast_transfer_expiry(node_addr) {
        Ok(e) => e,
        Err(e) => {
            zeroize_bytes(&mut memo_key);
            return Err(e);
        }
    };
    let signed_tx = xcr_sdk::sign_fast_transaction_agile(
        &crate::cli_chain(),
        &mut kp,
        kind,
        Some(expires_epoch),
    )
    .map_err(|e| {
        zeroize_bytes(&mut memo_key);
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agile FastTransfer signing failed: {e:?}"),
        )
    })?;
    let tx_id = signed_tx.id;

    let encrypted_memo = seal_stealth_memo_v2(&memo_key, &final_memo);
    zeroize_bytes(&mut memo_key);
    let output_bytes = stealth_out.to_bytes();

    // Crash-safe durability: journal pending `AnnounceStealthOutputV3` payload to owner-only
    // `<wallet>.stealthoutbox` BEFORE submitting `SubmitBulletproofFastPay` so a crash or drop
    // right after L1 settlement can NEVER strand recipient stealth funds!
    let outbox_path = wallet_path_opt.map(|wp| cli_sidecar_path(wp, "stealthoutbox"));
    if let Some(ref ob) = outbox_path {
        crate::stealth_sync_engine::record_pending_stealth_announcement(
            ob,
            master,
            crate::stealth_sync_engine::PendingStealthAnnouncement {
                tx_id,
                one_time_address: stealth_out.one_time_address,
                output_bytes: output_bytes.clone(),
                encrypted_memo: encrypted_memo.clone(),
            },
        )?;
    }

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx: signed_tx,
        value_commitment: v_commit.to_bytes(),
        bulletproof_672: bp_bytes,
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    match &resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        } => {
            if guard {
                crate::recipient_shield::remember_paid(master, &shield_to)?;
            }
            if let Some(wp) = wallet_path_opt {
                EncryptedActivityLog::append_and_persist(
                    &cli_sidecar_path(wp, "history"),
                    master,
                    "sent",
                    final_amount,
                    tx_id.to_hex(),
                    &final_memo,
                );
            }
            announce_stealth_output_with_retry(
                node_addr,
                output_bytes,
                encrypted_memo,
                *tx_id,
                stealth_out.one_time_address,
            )?;
            if let Some(ref ob) = outbox_path {
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    ob,
                    master,
                    &stealth_out.one_time_address,
                );
            }
        }
        NodeRpcResponse::FastPayReceipt {
            accepted: false, ..
        } => {
            if let Some(ref ob) = outbox_path {
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    ob,
                    master,
                    &stealth_out.one_time_address,
                );
            }
        }
        _ => {}
    }
    Ok(resp)
}

/// Builds an offline-verifiable signed 1-RTT plaintext `FastTransfer` using an explicit
/// [`RotatedAccountBinding`] (supporting Genesis `Hybrid65`, `HybridMlDsa87`, `SlhDsa`, and
/// post-lattice `SLH-DSA-256s` `0x07` rotated accounts, plus full `u128` amounts; `[S5-E5]`,
/// `[S5-M1]`).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_compact_fast_transfer_agile(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    binding: &RotatedAccountBinding,
    nonce: u64,
    recipient_tag: &[u8],
    target_meta: &StealthMetaAddress,
    amount: Amount,
    fee: Amount,
    memo: &str,
    expires_epoch: EpochId,
) -> io::Result<(Transaction, [u8; 32], StealthOutput, Vec<u8>)> {
    let mut kp = binding.signing_keypair(master_seed).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported active signing scheme {:?} for account",
                binding.active_scheme
            ),
        )
    })?;
    let from = binding.account_address;
    let mut eph_seed = fast_payment_ephemeral_seed(master_seed, nonce, recipient_tag);
    let derived = derive_stealth_output_with_memo_key(target_meta, &eph_seed);
    zeroize_bytes(&mut eph_seed);
    let (stealth_out, mut stealth_tweak, mut memo_key) = derived.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "recipient stealth address has an invalid ML-KEM or X25519 key",
        )
    })?;
    zeroize_bytes(&mut stealth_tweak);

    let (v_commit_bytes, commitment_hash) =
        xcr_consensus::plaintext_fast_transfer_commitment(&from, nonce, amount);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let signed_tx = xcr_sdk::sign_fast_transaction_agile(chain, &mut kp, kind, Some(expires_epoch))
        .map_err(|e| {
            zeroize_bytes(&mut memo_key);
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("agile FastTransfer signing failed: {e:?}"),
            )
        })?;
    let encrypted_memo = seal_stealth_memo_v2(&memo_key, memo);
    zeroize_bytes(&mut memo_key);
    Ok((signed_tx, v_commit_bytes, stealth_out, encrypted_memo))
}

/// Builds an offline-verifiable signed 1-RTT plaintext `FastTransfer` using the deterministic
/// zero-range-proof commitment (`0` Bulletproof bytes, saving `672 B` per packet and skipping
/// client Bulletproof proving CPU, `IFR-11`).
///
/// Returns `(tx, value_commitment, stealth_output, encrypted_memo)`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_compact_fast_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    nonce: u64,
    recipient_tag: &[u8],
    target_meta: &StealthMetaAddress,
    amount: Amount,
    fee: Amount,
    memo: &str,
    expires_epoch: EpochId,
) -> io::Result<(Transaction, [u8; 32], StealthOutput, Vec<u8>)> {
    let from = xcr_sdk::account_keypair(master_seed).address();
    let binding = RotatedAccountBinding::from_key_record(from, None);
    build_signed_compact_fast_transfer_agile(
        chain,
        master_seed,
        &binding,
        nonce,
        recipient_tag,
        target_meta,
        amount,
        fee,
        memo,
        expires_epoch,
    )
}

/// Sends a stealth payment of arbitrary `u128` `amount` (supporting multi-billion XCR
/// institutional settlements above the `18.44M XCR` Bulletproof64 cap by routing `> u64::MAX`
/// bits automatically over compact zero-range-proof `FastTransfer`, `[S5-M1]`).
pub fn cli_send_stealth_payment_u128(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if amount.bits() > u128::from(u64::MAX) {
        cli_send_compact_fast_payment_with_memo(
            wallet_path,
            recipient_tag,
            amount,
            fee,
            memo,
            node_addr,
        )
    } else {
        cli_send_bulletproof_payment_with_memo(
            wallet_path,
            recipient_tag,
            amount,
            fee,
            memo,
            node_addr,
        )
    }
}

/// Sends a compact zero-range-proof `FastTransfer` signed under an explicit
/// [`RotatedAccountBinding`] (e.g. an account rotated to `SLH-DSA-256s` `0x07`, `[S5-E5]`).
pub fn cli_send_compact_fast_payment_for_account(
    wallet_path: &WalletFile,
    binding: &RotatedAccountBinding,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_compact_fast_payment_for_binding_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        binding,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// Builds a signed 1-RTT compact zero-range-proof `FastTransfer` (`0`-byte proof, saving `672 B`
/// on the wire and skipping client Bulletproof proving CPU, `IFR-11`) and submits it to `node_addr`.
pub fn cli_send_compact_fast_payment(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_send_compact_fast_payment_with_memo(wallet_path, recipient_tag, amount, fee, "", node_addr)
}

/// Builds a signed 1-RTT compact zero-range-proof `FastTransfer` (`0`-byte proof, saving `672 B`
/// per packet, `IFR-11`) with an optional end-to-end encrypted stealth memo (`<= 64` UTF-8 bytes),
/// supporting `xcr:` URIs and `@handle` resolution.
pub fn cli_send_compact_fast_payment_with_memo(
    wallet_path: &WalletFile,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_compact_fast_payment_with_memo_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// In-memory seed variant of [`cli_send_compact_fast_payment_with_memo`] (`0` temporary key files).
pub fn cli_send_compact_fast_payment_with_memo_with_seed(
    seed: &[u8; 32],
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_compact_fast_payment_with_memo_inner(
        seed,
        None,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

/// Rotated-binding-aware variant of [`cli_send_compact_fast_payment_with_memo_with_seed`]
/// signing with `binding.active_scheme` (e.g. `SLH-DSA-256s` `0x07` or `HybridMlDsa87`) for
/// `binding.account_address` (`RB2-M05`).
#[allow(clippy::too_many_arguments)]
pub fn cli_send_compact_fast_payment_for_binding(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    binding: &RotatedAccountBinding,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_compact_fast_payment_for_binding_inner(
        seed,
        wallet_path_opt,
        binding,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_compact_fast_payment_with_memo_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
    guard: bool,
) -> io::Result<NodeRpcResponse> {
    let (from, _, binding_opt) = match wallet_path_opt {
        Some(wp) => crate::key_change::active_account_for_wallet(Some(wp), master),
        None => crate::key_change::resolve_active_account_for_seed(master),
    };
    let binding = binding_opt.unwrap_or_else(|| RotatedAccountBinding::from_key_record(from, None));
    send_compact_fast_payment_for_binding_inner(
        master,
        wallet_path_opt,
        &binding,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
        guard,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_compact_fast_payment_for_binding_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    binding: &RotatedAccountBinding,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
    guard: bool,
) -> io::Result<NodeRpcResponse> {
    let _quiet = (!guard).then(crate::silent_sos::quiet);
    let from = binding.account_address;

    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Account is not registered on target node",
        ));
    };

    let recipient = std::str::from_utf8(recipient_tag).map_err(|_| {
        io::Error::from(xcr_sdk::ResolveError::Unrecognized(
            "<non-UTF-8 bytes>".into(),
        ))
    })?;
    let (target_meta, uri_amount, uri_memo) =
        resolve_recipient_destination_for_seed(master, wallet_path_opt, recipient, node_addr)?;
    let final_amount = reconcile_uri_amount(uri_amount, amount)?;
    let private_address = target_meta.to_uri();
    let shield_to = crate::recipient_shield::ShieldTo {
        text: Some(recipient),
        private: Some(&private_address),
        address: None,
    };
    if guard {
        crate::recipient_shield::gate(master, &shield_to, final_amount)?;
    }
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let expires_epoch = crate::cli_fast_transfer_expiry(node_addr)?;
    let (tx, v_commit_bytes, stealth_out, encrypted_memo) =
        build_signed_compact_fast_transfer_agile(
            &crate::cli_chain(),
            master,
            binding,
            nonce,
            recipient_tag,
            &target_meta,
            final_amount,
            fee,
            &final_memo,
            expires_epoch,
        )?;

    let output_bytes = stealth_out.to_bytes();
    let outbox_path = wallet_path_opt.map(|wp| cli_sidecar_path(wp, "stealthoutbox"));
    if let Some(ref ob) = outbox_path {
        crate::stealth_sync_engine::record_pending_stealth_announcement(
            ob,
            master,
            crate::stealth_sync_engine::PendingStealthAnnouncement {
                tx_id: tx.id,
                one_time_address: stealth_out.one_time_address,
                output_bytes: output_bytes.clone(),
                encrypted_memo: encrypted_memo.clone(),
            },
        )?;
    }

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment: v_commit_bytes,
        bulletproof_672: Vec::new(),
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    match &resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        } => {
            if guard {
                crate::recipient_shield::remember_paid(master, &shield_to)?;
            }
            if let Some(wp) = wallet_path_opt {
                EncryptedActivityLog::append_and_persist(
                    &cli_sidecar_path(wp, "history"),
                    master,
                    "sent",
                    final_amount,
                    tx_id.to_hex(),
                    &final_memo,
                );
            }
            announce_stealth_output_with_retry(
                node_addr,
                output_bytes,
                encrypted_memo,
                *tx_id,
                stealth_out.one_time_address,
            )?;
            if let Some(ref ob) = outbox_path {
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    ob,
                    master,
                    &stealth_out.one_time_address,
                );
            }
        }
        NodeRpcResponse::FastPayReceipt {
            accepted: false, ..
        } => {
            if let Some(ref ob) = outbox_path {
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    ob,
                    master,
                    &stealth_out.one_time_address,
                );
            }
        }
        _ => {}
    }
    Ok(resp)
}

/// Resolves a full `Address`: checksummed `address:…` text or a registered `@handle.xcr`
/// protected by Trust-On-First-Use (`TOFU`) handle key pinning (`16 H-02`).
///
/// Refuses unchecksummed raw 64-hex and ambiguous short hex prefixes (never delegates address
/// resolution to untrusted remote `InspectQuery` prefix lookups).
pub fn cli_resolve_account_address(addr_str: &str, node_addr: SocketAddr) -> io::Result<Address> {
    cli_resolve_account_address_inner(None, None, addr_str, node_addr)
}

/// Wallet-pinned variant of [`cli_resolve_account_address`] enforcing `<wallet>.handlepins` TOFU
/// verification on disk whenever `wallet_path` is `Some` (`16 H-02`).
pub fn cli_resolve_account_address_for_wallet(
    wallet_path: Option<&Path>,
    addr_str: &str,
    node_addr: SocketAddr,
) -> io::Result<Address> {
    cli_resolve_account_address_inner(None, wallet_path, addr_str, node_addr)
}

/// Seed- and wallet-pinned variant of [`cli_resolve_account_address`] (`16 H-02`).
pub fn cli_resolve_account_address_for_seed(
    seed: &[u8; 32],
    wallet_path: Option<&Path>,
    addr_str: &str,
    node_addr: SocketAddr,
) -> io::Result<Address> {
    cli_resolve_account_address_inner(Some(seed), wallet_path, addr_str, node_addr)
}

fn cli_resolve_account_address_inner(
    seed_opt: Option<&[u8; 32]>,
    wallet_path_opt: Option<&Path>,
    addr_str: &str,
    node_addr: SocketAddr,
) -> io::Result<Address> {
    let trimmed = addr_str.trim();
    if xcr_crypto::is_node_address_text(trimmed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "that identifies a node, so it can't be paid. Pay a checksummed address:… string or @handle.xcr",
        ));
    }
    if let Some(addr) = xcr_crypto::parse_payable_address(trimmed) {
        return Ok(addr);
    }
    if trimmed.starts_with('@') || trimmed.to_ascii_lowercase().ends_with(".xcr") {
        let canon = xcr_sdk::normalize_xcr_handle(trimmed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid @handle `{trimmed}`"),
            )
        })?;
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::ResolveHandle {
                name: trimmed.to_owned(),
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        return match crate::handles::validate_handle_resolution_response(&canon, resp)? {
            NodeRpcResponse::HandleResolution {
                found: true,
                owner,
                stealth_uri,
                owner_since_epoch,
                ..
            } => {
                if let Some(wp) = wallet_path_opt {
                    crate::handles::check_or_record_handle_tofu_pin(
                        wp,
                        &canon,
                        &owner,
                        &stealth_uri,
                        owner_since_epoch,
                    )?;
                } else if let Some(seed) = seed_opt {
                    crate::handles::check_or_record_seed_handle_tofu_pin(
                        seed,
                        &canon,
                        &owner,
                        &stealth_uri,
                        owner_since_epoch,
                    )?;
                } else {
                    crate::handles::check_or_record_default_handle_tofu_pin(
                        &canon,
                        &owner,
                        &stealth_uri,
                        owner_since_epoch,
                    )?;
                }
                Ok(owner)
            }
            NodeRpcResponse::HandleResolution { .. } => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("handle `{trimmed}` is not registered"),
            )),
            other => Err(io::Error::other(format!(
                "unexpected ResolveHandle reply: {other:?}"
            ))),
        };
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "could not resolve full account address `{trimmed}` (use checksummed `address:…` or `@handle.xcr`; unchecksummed raw hex and ambiguous short prefixes are refused)"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use xcr_crypto::{Signature, open_stealth_memo, verify_account_spend};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::{DEFAULT_ACCOUNT_DAILY_LIMIT, MIN_BASE_FEE_BITS};

    #[test]
    fn compact_zero_range_proof_fast_transfer_saves_672_bytes_and_verifies() {
        let chain = ChainDomain::new("xcr-compact-fast-test", Hash32::from_bytes([0x31; 32]));
        let sender_seed = [0x41; 32];
        let recipient_kp = xcr_sdk::stealth_keypair(&[0x42; 32]);
        let recipient_uri = recipient_kp.meta_address().to_uri();
        let amount = Amount::from_bits(125_000);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

        let (tx0, v_commit0, stealth_out0, enc_memo0) = build_signed_compact_fast_transfer(
            &chain,
            &sender_seed,
            0,
            recipient_uri.as_bytes(),
            &recipient_kp.meta_address(),
            amount,
            fee,
            "coffee order #42",
            EpochId(100),
        )
        .expect("compact fast transfer builds cleanly");

        let sender_kp = xcr_sdk::account_keypair(&sender_seed);
        let (expected_v_commit, expected_commit_hash) =
            xcr_consensus::plaintext_fast_transfer_commitment(&sender_kp.address(), 0, amount);
        assert_eq!(v_commit0, expected_v_commit);
        match &tx0.kind {
            TransactionKind::FastTransfer {
                from,
                to_stealth,
                stealth_view_tag,
                amount: tx_amt,
                fee: tx_fee,
                nonce,
                commitment,
                innocence_nullifier,
            } => {
                assert_eq!(*from, sender_kp.address());
                assert_eq!(*to_stealth, stealth_out0.one_time_address);
                assert_eq!(*stealth_view_tag, stealth_out0.view_tag);
                assert_eq!(*tx_amt, amount);
                assert_eq!(*tx_fee, fee);
                assert_eq!(*nonce, 0);
                assert_eq!(*commitment, expected_commit_hash);
                assert_eq!(*innocence_nullifier, None);
            }
            other => panic!("expected FastTransfer, got {other:?}"),
        }

        // Hybrid signature verifies on first spend (publishes HybridKeyBundle):
        let sig0 = Signature::from_bytes(&tx0.signature_bytes).expect("valid signature");
        let bundle = verify_account_spend(&sender_kp.public_key(), tx0.id.as_bytes(), &sig0, None)
            .expect("valid first-spend signature")
            .expect("first spend embeds key bundle")
            .clone();

        // Subsequent nonce omits bundle AND saves 672 B proof compared to BulletproofRange64:
        let (tx1, v_commit1, _, _) = build_signed_compact_fast_transfer(
            &chain,
            &sender_seed,
            1,
            recipient_uri.as_bytes(),
            &recipient_kp.meta_address(),
            amount,
            fee,
            "",
            EpochId(100),
        )
        .expect("nonce 1 compact fast transfer");
        let sig1 = Signature::from_bytes(&tx1.signature_bytes).expect("valid signature");
        assert!(
            verify_account_spend(
                &sender_kp.public_key(),
                tx1.id.as_bytes(),
                &sig1,
                Some(&bundle),
            )
            .is_ok()
        );

        let compact_req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx1.clone(),
            value_commitment: v_commit1,
            bulletproof_672: Vec::new(),
        };
        let with_dummy_672_req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx1,
            value_commitment: v_commit1,
            bulletproof_672: vec![0xaa; BulletproofRange64::SERIALIZED_SIZE_64BIT],
        };
        let compact_wire = compact_req.encode();
        let full_wire = with_dummy_672_req.encode();
        assert_eq!(
            full_wire.len() - compact_wire.len(),
            BulletproofRange64::SERIALIZED_SIZE_64BIT
        );
        assert_eq!(
            NodeRpcRequest::decode(&compact_wire),
            Some(compact_req.clone())
        );

        // Recipient scans stealth output and decrypts memo:
        let (_, memo_key) = recipient_kp
            .scan_and_open_with_memo_key(&stealth_out0)
            .expect("recipient recognizes stealth output");
        assert_eq!(
            open_stealth_memo(&memo_key, &enc_memo0).as_deref(),
            Some("coffee order #42")
        );

        // Replacing the payment before the account nonce advances must not reuse the ephemeral.
        let (_, _, stealth_again, memo_again) = build_signed_compact_fast_transfer(
            &chain,
            &sender_seed,
            0,
            recipient_uri.as_bytes(),
            &recipient_kp.meta_address(),
            amount,
            fee,
            "coffee order #42",
            EpochId(100),
        )
        .expect("second payment at the same nonce");
        assert_ne!(stealth_out0.ephemeral_pub, stealth_again.ephemeral_pub);
        assert_ne!(
            stealth_out0.one_time_address,
            stealth_again.one_time_address
        );
        assert_ne!(enc_memo0, memo_again);
        let (_, memo_key_again) = recipient_kp
            .scan_and_open_with_memo_key(&stealth_again)
            .expect("recipient recognizes the fresh ephemeral");
        assert_eq!(
            open_stealth_memo(&memo_key_again, &memo_again).as_deref(),
            Some("coffee order #42")
        );
    }

    #[test]
    fn cli_send_compact_fast_payment_with_memo_submits_zero_byte_proof_and_logs_history() {
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7711_0001,
            Duration::from_secs(15),
        )
        .expect("bind mock node endpoint");
        let node_addr = ep.local_addr();
        let (done_tx, done_rx) = mpsc::channel();

        let server = std::thread::spawn(move || {
            let mut saw_zero_proof = false;
            let mut announced_memo = Vec::new();
            for _ in 0..4 {
                let (src, pkt) = ep.recv_packet().expect("receive RPC packet");
                let req = NodeRpcRequest::decode(&pkt.frame.payload).expect("decode RPC request");
                let resp = match req {
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(50).unwrap(),
                        nonce: 4,
                        daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay {
                        tx,
                        value_commitment,
                        bulletproof_672,
                    } => {
                        assert!(bulletproof_672.is_empty(), "expected 0-byte proof");
                        if let TransactionKind::FastTransfer {
                            from,
                            nonce,
                            amount,
                            commitment,
                            ..
                        } = &tx.kind
                        {
                            let (exp_val, exp_commit) =
                                xcr_consensus::plaintext_fast_transfer_commitment(
                                    from, *nonce, *amount,
                                );
                            assert_eq!(value_commitment, exp_val);
                            assert_eq!(*commitment, exp_commit);
                        } else {
                            panic!("expected FastTransfer");
                        }
                        saw_zero_proof = true;
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 140,
                            fee_worker: Amount::from_bits(7),
                            fee_burned: Amount::from_bits(2),
                            new_state_root: Hash32::from_bytes([0x99; 32]),
                            message: "accepted compact fast transfer".to_owned(),
                        }
                    }
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(0),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::AnnounceStealthOutputV3 { encrypted_memo, .. } => {
                        announced_memo = encrypted_memo;
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .expect("send mock RPC reply");
                if !announced_memo.is_empty() {
                    break;
                }
            }
            done_tx.send((saw_zero_proof, announced_memo)).unwrap();
        });

        let dir = std::env::temp_dir().join(format!(
            "xcr_compact_fast_test_{}_{}",
            std::process::id(),
            xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("sender.wallet"));
        crate::save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();

        let recipient_kp = xcr_sdk::stealth_keypair(&[0x77; 32]);
        let recipient_uri = recipient_kp.meta_address().to_uri();
        let resp = cli_send_compact_fast_payment_with_memo(
            &wallet,
            recipient_uri.as_bytes(),
            Amount::from_bits(75_000),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            "compact fast memo",
            node_addr,
        )
        .expect("compact fast payment succeeds");
        assert!(matches!(
            resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let (saw_zero_proof, announced_memo) =
            done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        server.join().unwrap();
        assert!(saw_zero_proof);
        assert!(!announced_memo.is_empty());

        let history = crate::cli_read_activity_history(&wallet).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].kind, "sent");
        assert_eq!(history[0].amount, Amount::from_bits(75_000));
        assert_eq!(history[0].memo, "compact fast memo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflicting_payment_uri_amount_and_explicit_amount_is_rejected() {
        let uri_amt = Amount::from_credits(100).unwrap();
        let explicit_amt = Amount::from_credits(5).unwrap();
        let err = reconcile_uri_amount(Some(uri_amt), explicit_amt).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Matching amounts, URI-only (explicit=0), or explicit-only (uri=None/0) all succeed.
        assert_eq!(
            reconcile_uri_amount(Some(uri_amt), uri_amt).unwrap(),
            uri_amt
        );
        assert_eq!(
            reconcile_uri_amount(Some(uri_amt), Amount::ZERO).unwrap(),
            uri_amt
        );
        assert_eq!(
            reconcile_uri_amount(None, explicit_amt).unwrap(),
            explicit_amt
        );
        assert_eq!(
            reconcile_uri_amount(Some(Amount::ZERO), explicit_amt).unwrap(),
            explicit_amt
        );
    }

    #[test]
    fn announce_stealth_output_failure_is_surfaced_not_swallowed() {
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7711_0002,
            Duration::from_secs(10),
        )
        .expect("bind mock node endpoint");
        let node_addr = ep.local_addr();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut announce_attempts = 0usize;
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(0),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(50).unwrap(),
                        nonce: 0,
                        daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 50,
                            fee_worker: Amount::from_bits(7),
                            fee_burned: Amount::from_bits(2),
                            new_state_root: Hash32::from_bytes([0xaa; 32]),
                            message: "ok".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        announce_attempts += 1;
                        NodeRpcResponse::Error("rate limited".into())
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                if announce_attempts >= ANNOUNCE_STEALTH_MAX_ATTEMPTS {
                    break;
                }
            }
            announce_attempts
        });

        let recipient_uri = xcr_sdk::stealth_keypair(&[0x78; 32])
            .meta_address()
            .to_uri();
        let err = cli_send_compact_fast_payment_with_memo_with_seed(
            &[0x44; 32],
            recipient_uri.as_bytes(),
            Amount::from_bits(10_000),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            "must surface error",
            node_addr,
        )
        .unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let attempts = server.join().unwrap();
        assert_eq!(attempts, ANNOUNCE_STEALTH_MAX_ATTEMPTS);
        assert!(
            err.to_string().contains("AnnounceStealthOutputV3 failed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rotated_slh_dsa_256s_account_signs_and_verifies_compact_fast_transfer_above_u64_max() {
        let chain = ChainDomain::new("xcr-slh-fast-test", Hash32::from_bytes([0x55; 32]));
        let sender_seed = [0x91; 32];
        let genesis_addr = xcr_sdk::account_keypair(&sender_seed).address();
        let binding = RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 1,
        };
        let recipient_kp = xcr_sdk::stealth_keypair(&[0x92; 32]);
        let recipient_uri = recipient_kp.meta_address().to_uri();
        // 25,000,000 XCR (> u64::MAX = 18.44M XCR)!
        let huge_amount = Amount::from_credits(25_000_000).unwrap();
        assert!(huge_amount.bits() > u128::from(u64::MAX));

        let (tx, _, _, _) = build_signed_compact_fast_transfer_agile(
            &chain,
            &sender_seed,
            &binding,
            7,
            recipient_uri.as_bytes(),
            &recipient_kp.meta_address(),
            huge_amount,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            "treasury settlement",
            EpochId(100),
        )
        .expect("SLH-DSA-256s u128 fast transfer must build");
        let slh_pub = xcr_sdk::slh_dsa_256s_account_keypair(&sender_seed).public_key();
        xcr_sdk::verify_agile_account_message(&slh_pub, tx.id.as_bytes(), &tx.signature_bytes)
            .expect("SLH-DSA-256s agile signature must verify");
    }

    #[test]
    fn resolve_account_address_rejects_short_hex_prefix_and_enforces_tofu_handle_pinning() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;

        let mut ep = DatagramEndpoint::bind_loopback(0xc721, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let switched = Arc::new(AtomicBool::new(false));
        let switched_bg = Arc::clone(&switched);
        let owner1 = Address::from_bytes([0x31; 32]);
        let owner2 = Address::from_bytes([0x32; 32]);
        let uri1 = xcr_sdk::stealth_keypair(&[0x31; 32])
            .meta_address()
            .to_uri();
        let uri2 = xcr_sdk::stealth_keypair(&[0x32; 32])
            .meta_address()
            .to_uri();

        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { .. } => {
                        let (owner, stealth_uri) = if switched_bg.load(Ordering::SeqCst) {
                            (owner2, uri2.clone())
                        } else {
                            (owner1, uri1.clone())
                        };
                        NodeRpcResponse::HandleResolution {
                            found: true,
                            normalized_name: "tofu_h02_check".to_owned(),
                            owner,
                            stealth_uri,
                            owner_since_epoch: 5,
                        }
                    }
                    NodeRpcRequest::InspectQuery { .. } => {
                        panic!("16 H-02: short hex prefix must NEVER query InspectQuery RPC!")
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Short hex prefix is rejected immediately without calling `InspectQuery` (`16 H-02`).
        let short_err = cli_resolve_account_address("31313131", node_addr).unwrap_err();
        assert_eq!(short_err.kind(), io::ErrorKind::InvalidInput);

        // 2. First `@handle` resolution pins the owner + stealth key via TOFU (`16 H-02`).
        assert_eq!(
            cli_resolve_account_address("@tofu_h02_check.xcr", node_addr).unwrap(),
            owner1
        );
        // 3. Compromised RPC swapping owner/key is IMMEDIATELY refused with `PermissionDenied`!
        switched.store(true, Ordering::SeqCst);
        let swap_err = cli_resolve_account_address("@tofu_h02_check.xcr", node_addr).unwrap_err();
        assert_eq!(swap_err.kind(), io::ErrorKind::PermissionDenied);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
