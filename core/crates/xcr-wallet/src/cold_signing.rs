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

//! Cold signing: prepare on an online device, sign on an offline one, broadcast online.
//!
//! Every step works in memory for an app that holds the unlocked seed or the watch-only key
//! itself ([`cold_prepare`], [`cli_cold_review_with_seed`], [`cli_cold_sign_offline_with_seed`],
//! [`cold_broadcast`] with a [`ColdTransferBundle`]), and from files for the command line
//! ([`cli_cold_prepare`], [`cli_cold_sign_offline`], [`cli_cold_broadcast`]). Claiming private
//! payments sent to a cold wallet works the same way ([`cold_claim_prepare`],
//! [`ColdClaimBundle`], [`cold_claim_broadcast`]).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use crate::node_rpc::rpc_call;
use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{PublicKey, SignatureScheme, seal_stealth_memo_v2, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, Transaction};
use xcr_sdk::{
    ColdReplyCollector, ColdReplyProgress, ColdRequestCollector, ColdRequestProgress, ColdReview,
    ColdReviewRecipient, ColdSignError, ColdSignRequest, ColdTransferRequest, LocalHandleBook,
    UnsignedColdTransfer, hex_decode, hex_decode_array, hex_encode_into,
    require_quantum_safe_account,
};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::resolve_recipient_destination;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed_with_role_zeroizing};

mod claims;

// One group each: the developer site lists the module's items in this order, and rustfmt sorts
// `use` lines that touch.
pub use claims::*;

/// The watch-only 33-byte `PublicKey` (`66` hex chars) of the wallet with `seed` and its
/// Account address, for an online watch-only device to prepare cold transfers with.
pub fn cli_export_watch_pubkey_hex_with_seed(seed: &[u8; 32]) -> (Address, String) {
    let (addr, kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    (addr, account_key_hex(&kp.public_key()))
}

/// Exports the watch-only 33-byte `PublicKey` (`66` hex chars) of `wallet_path` so an online
/// watch-only device can prepare cold transfers without holding the private seed.
pub fn cli_export_watch_pubkey_hex(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (addr, kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    Ok((addr, account_key_hex(&kp.public_key())))
}

/// `scheme ‖ key commitment` as 66 hex characters: the form `export-pubkey` prints.
pub fn account_key_hex(key: &PublicKey) -> String {
    let mut hex66 = String::with_capacity(66);
    hex_encode_into(&mut hex66, &[key.scheme as u8]);
    hex_encode_into(&mut hex66, key.merkle_root.as_bytes());
    hex66
}

pub(crate) fn parse_watch_pubkey_hex(hex66: &str) -> Option<xcr_crypto::PublicKey> {
    let raw = hex_decode_array::<33>(hex66.trim())?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    let root: [u8; 32] = raw[1..33].try_into().ok()?;
    Some(xcr_crypto::PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

fn corrupt(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt bundle: {what}"),
    )
}

fn refused(e: ColdSignError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())
}

/// Each text part with its QR code rendered for a terminal.
pub fn with_terminal_qr(parts: Vec<String>) -> Vec<(String, String)> {
    parts
        .into_iter()
        .map(|part| {
            let qr = xcr_sdk::QrCode::encode_str(&part)
                .map(|q| q.to_terminal_unicode())
                .unwrap_or_default();
            (part, qr)
        })
        .collect()
}

/// The online device's half of a prepared cold transfer: the request the offline device signs
/// and the public pieces sent with the signed transfer (its range proof and the announcement
/// that lets the recipient find it). Nothing in it is secret.
///
/// An app keeps it in memory between preparing and broadcasting; the command line saves it as
/// a file ([`Self::to_text`], one item per line, the same file earlier versions wrote).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdTransferBundle {
    /// The request shown to the offline device: an `xcrunsigned2_` request, or an
    /// `xcrunsigned1_` one in a bundle an earlier version prepared.
    pub request: ColdSignRequest,
    /// The account the transfer spends from: a hybrid or hybrid multisig key.
    pub account_key: PublicKey,
    pub ephemeral_pub: [u8; 32],
    /// The 672-byte range proof for the transfer's value commitment.
    pub bulletproof: Vec<u8>,
    /// The note to the recipient, sealed (empty for none).
    pub encrypted_memo: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    /// PQ Carrot Janus authentication tag binding the one-time key to the KEM ciphertext.
    pub janus_tag: [u8; 16],
    /// Optional sender-recoverable OVK ciphertext.
    pub out_ciphertext: Vec<u8>,
}

impl ColdTransferBundle {
    /// The transfer the offline device signs.
    pub fn unsigned(&self) -> Option<&UnsignedColdTransfer> {
        self.request.transfer()
    }

    /// The request as one piece of text.
    pub fn request_uri(&self) -> String {
        self.request.to_uri()
    }

    /// The request as QR parts to show the offline device one after another (three for an
    /// `xcrunsigned2_` request).
    pub fn request_qr_parts(&self) -> Vec<String> {
        match &self.request {
            ColdSignRequest::Transfer(r) => r.to_qr_parts(),
            other => vec![other.to_uri()],
        }
    }

    /// A collector for the offline device's reply to this transfer, for an app that scans its
    /// QR parts one at a time. Automatically supports both unrotated and rotated PQ accounts
    /// (`SLH-DSA-256s` / `HybridMlDsa87`, `HI-31`). Hand the transaction it completes to
    /// [`cold_submit`].
    pub fn reply_collector(&self) -> io::Result<ColdReplyCollector> {
        let unsigned = self
            .unsigned()
            .ok_or_else(|| corrupt("transfer bundle does not hold a transfer request"))?
            .clone();
        let res = if self.account_key.to_address() == unsigned.from {
            ColdReplyCollector::new(crate::cli_chain(), unsigned, self.account_key)
        } else {
            ColdReplyCollector::new_for_rotated(crate::cli_chain(), unsigned, self.account_key)
        };
        res.map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("air-gapped reply refused: {e}"),
            )
        })
    }

    /// `request\naccount key (66 hex)\nephemeral key\nrange proof\nsealed note\nKEM ciphertext\n`.
    pub fn to_text(&self) -> String {
        let mut out = self.request_uri();
        out.push('\n');
        out.push_str(&account_key_hex(&self.account_key));
        out.push('\n');
        hex_encode_into(&mut out, &self.ephemeral_pub);
        out.push('\n');
        hex_encode_into(&mut out, &self.bulletproof);
        out.push('\n');
        hex_encode_into(&mut out, &self.encrypted_memo);
        out.push('\n');
        hex_encode_into(&mut out, &self.kem_ciphertext);
        out.push('\n');
        hex_encode_into(&mut out, &self.janus_tag);
        out.push('\n');
        hex_encode_into(&mut out, &self.out_ciphertext);
        out.push('\n');
        out
    }

    /// Reads [`Self::to_text`], including bundles written by earlier versions (with an
    /// `xcrunsigned1_` request).
    pub fn from_text(text: &str) -> io::Result<Self> {
        let mut lines = text.lines();
        let mut next = |what: &str| lines.next().ok_or_else(|| corrupt(what));
        let request = ColdSignRequest::from_uri(next("request")?)
            .ok()
            .filter(|r| r.transfer().is_some())
            .ok_or_else(|| corrupt("invalid unsigned transfer"))?;
        let account_key =
            parse_watch_pubkey_hex(next("pubkey")?).ok_or_else(|| corrupt("invalid pubkey"))?;
        let ephemeral_pub =
            hex_decode_array::<32>(next("eph")?).ok_or_else(|| corrupt("invalid eph"))?;
        let bulletproof = hex_decode(next("bp")?).ok_or_else(|| corrupt("invalid bp"))?;
        let encrypted_memo = hex_decode(next("memo").unwrap_or("")).unwrap_or_default();
        let kem_ciphertext = hex_decode(lines.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "bundle has no ML-KEM ciphertext (prepared by an older version)",
            )
        })?)
        .ok_or_else(|| corrupt("invalid kem ciphertext"))?;
        let janus_tag = match lines.next() {
            Some(line) if !line.trim().is_empty() => {
                hex_decode_array::<16>(line).ok_or_else(|| corrupt("invalid janus tag"))?
            }
            _ => [0u8; 16],
        };
        let out_ciphertext = match lines.next() {
            Some(line) if !line.trim().is_empty() => {
                hex_decode(line).ok_or_else(|| corrupt("invalid out ciphertext"))?
            }
            _ => Vec::new(),
        };
        Ok(Self {
            request,
            account_key,
            ephemeral_pub,
            bulletproof,
            encrypted_memo,
            kem_ciphertext,
            janus_tag,
            out_ciphertext,
        })
    }

    /// Saves [`Self::to_text`] to `path` with owner-only permissions.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        xcr_sdk::owner_only::write_owner_only_file(path, self.to_text().as_bytes())
    }

    /// Reads an owner-only bundle file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = xcr_sdk::owner_only::read_owner_only_file(path)?;
        let text = String::from_utf8(raw).map_err(|_| corrupt("non-UTF-8 bundle file"))?;
        Self::from_text(&text)
    }
}

/// Online watch-only step 1, in memory, with optional explicit canonical rotated
/// `account_address` (`HI-31`): prepares a transfer of `amount` (plus `fee`) from
/// `account_address.unwrap_or_else(|| account_key.to_address())` signed by `account_key_hex66`
/// (from `export-pubkey` or `multisig-create`) to `recipient_str`.
#[allow(clippy::too_many_arguments)]
pub fn cold_prepare_for_account(
    account_address: Option<Address>,
    account_key_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    mut entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<ColdTransferBundle> {
    let account_key = match parse_watch_pubkey_hex(account_key_hex66) {
        Some(k) => k,
        None => {
            zeroize_bytes(&mut entropy);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid 66-hex watch-only pubkey (run `xcr-cli export-pubkey` on cold wallet)",
            ));
        }
    };
    if let Err(e) = require_quantum_safe_account(&account_key) {
        zeroize_bytes(&mut entropy);
        return Err(io::Error::new(io::ErrorKind::InvalidInput, e.to_string()));
    }
    let from = account_address.unwrap_or_else(|| account_key.to_address());
    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = (match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => {
            zeroize_bytes(&mut entropy);
            return Err(e);
        }
    })
    else {
        zeroize_bytes(&mut entropy);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "sender Pocket not registered on node",
        ));
    };

    let (target_meta, uri_amt, uri_memo) =
        match resolve_recipient_destination(None, recipient_str, node_addr) {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut entropy);
                return Err(e);
            }
        };
    let final_amount = match crate::transfers::reconcile_uri_amount(uri_amt, amount) {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut entropy);
            return Err(e);
        }
    };
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let prep_res = ColdTransferRequest::prepare(
        from,
        nonce,
        target_meta,
        final_amount,
        fee,
        &final_memo,
        entropy,
    );
    zeroize_bytes(&mut entropy);
    let (request, mut output) =
        prep_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let bp_res =
        BulletproofRange64::prove(final_amount, output.gamma, 64, &output.bulletproof_seed);
    zeroize_bytes(&mut output.bulletproof_seed);
    let (v_commit, bp_proof) = match bp_res {
        Some(pair) => pair,
        None => {
            zeroize_bytes(&mut output.memo_key);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Bulletproof prove failed",
            ));
        }
    };
    debug_assert_eq!(v_commit.to_bytes(), request.transfer.value_commitment);
    let encrypted_memo = seal_stealth_memo_v2(&output.memo_key, &request.memo);
    zeroize_bytes(&mut output.memo_key);
    Ok(ColdTransferBundle {
        request: ColdSignRequest::Transfer(Box::new(request)),
        account_key,
        ephemeral_pub: output.stealth_output.ephemeral_pub,
        bulletproof: bp_proof.to_bytes(),
        encrypted_memo,
        kem_ciphertext: std::mem::take(&mut output.stealth_output.kem_ciphertext),
        janus_tag: output.stealth_output.janus_tag,
        out_ciphertext: std::mem::take(&mut output.stealth_output.out_ciphertext),
    })
}

/// Online watch-only step 1, in memory: prepares a transfer of `amount` (plus `fee`) from the
/// account `account_key_hex66` (from `export-pubkey` or `multisig-create`) to `recipient_str`
/// as an `xcrunsigned2_` request and its public bundle. Needs no private key. The account must
/// be a hybrid or hybrid multisig account, on every network.
#[allow(clippy::too_many_arguments)]
pub fn cold_prepare(
    account_key_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<ColdTransferBundle> {
    cold_prepare_for_account(
        None,
        account_key_hex66,
        recipient_str,
        amount,
        fee,
        memo,
        entropy,
        node_addr,
    )
}

/// Online watch-only step 1 for an optional rotated canonical `account_address` (`HI-31`), saving
/// the public bundle to `bundle_path`.
#[allow(clippy::too_many_arguments)]
pub fn cli_cold_prepare_for_account(
    account_address: Option<Address>,
    sender_pubkey_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    bundle_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let bundle = cold_prepare_for_account(
        account_address,
        sender_pubkey_hex66,
        recipient_str,
        amount,
        fee,
        memo,
        entropy,
        node_addr,
    )?;
    bundle.save(bundle_path)?;
    let parts = with_terminal_qr(bundle.request_qr_parts());
    let n = parts.len();
    let qr = parts
        .iter()
        .enumerate()
        .map(|(i, (part, qr))| format!("--- QR code {} of {n} ---\n{qr}\n{part}", i + 1))
        .collect::<Vec<_>>()
        .join("\n\n");
    Ok((bundle.request_uri(), qr))
}

/// Online watch-only step 1: [`cold_prepare`], saving the public bundle to `bundle_path`.
/// Returns the request (`xcrunsigned2_...`) and its QR codes rendered for a terminal, one
/// after another.
#[allow(clippy::too_many_arguments)]
pub fn cli_cold_prepare(
    sender_pubkey_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    bundle_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    cli_cold_prepare_for_account(
        None,
        sender_pubkey_hex66,
        recipient_str,
        amount,
        fee,
        memo,
        entropy,
        bundle_path,
        node_addr,
    )
}

/// What the air-gapped device shows after signing a cold request.
#[derive(Clone, Debug)]
pub struct ColdSignOutput {
    /// What was signed, in plain words, as the review screen showed it.
    pub review: ColdReview,
    /// The request that was signed.
    pub request: ColdSignRequest,
    /// The whole reply as one piece of text (`xcrsigned2_...` or `xcrclaimsig1_...`), for a
    /// file or copy and paste.
    pub reply: String,
    /// The same reply as QR codes to show one after another: each `xcrpart1_...` part and its
    /// terminal rendering. A full hybrid signature is far too long for one QR code.
    pub qr_parts: Vec<(String, String)>,
}

impl ColdSignOutput {
    /// The transfer that was signed (`None` for a claim).
    pub fn unsigned(&self) -> Option<&UnsignedColdTransfer> {
        self.request.transfer()
    }
}

/// Reads a request given as text: a whole request of any kind, or all its `xcrpart1_` QR parts
/// in any order, separated by spaces, commas or new lines. An app scanning parts one at a time
/// uses an [`xcr_sdk::ColdRequestCollector`] instead.
pub fn read_cold_request(text: &str) -> io::Result<ColdSignRequest> {
    let mut collector = ColdRequestCollector::new();
    match collector
        .add(text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
    {
        ColdRequestProgress::Complete(request) => Ok(request),
        ColdRequestProgress::Partial { have, count } => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the request is incomplete: {have} of {count} QR parts given"),
        )),
    }
}

/// The wallet's saved contacts (its `aliases` sidecar), which name recipients on the review.
fn wallet_contacts(wallet_path: &Path) -> LocalHandleBook {
    LocalHandleBook::load(&cli_sidecar_path(wallet_path, "aliases"))
}

/// Air-gapped review, before the owner decides: checks `request_text` as far as this device can
/// and describes it in plain words ([`ColdReview::lines`]): who it pays as the owner would
/// recognise them (a name from `contacts`, or the recipient's short code), the amount, fee and
/// total, and [`xcr_sdk::RECIPIENT_NOT_CHECKED`] for an `xcrunsigned1_` request. A changed
/// request is refused here (`PermissionDenied`). Nothing is signed.
pub fn cli_cold_review_with_seed(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<ColdReview> {
    let (active_addr, _, _) = crate::key_change::resolve_active_account_for_seed(seed);
    read_cold_request(request_text)?
        .review_for_account(active_addr, seed, contacts)
        .map_err(refused)
}

/// [`cli_cold_review_with_seed`] for the wallet at `wallet_path`, with its saved contacts and
/// role-scoped `.accountbinding` (`HI-31`).
pub fn cli_cold_review(wallet_path: &WalletFile, request_text: &str) -> io::Result<ColdReview> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let contacts = (!role.is_decoy()).then(|| wallet_contacts(wallet_path));
    let (active_addr, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    read_cold_request(request_text)?
        .review_for_account(active_addr, seed.as_bytes(), contacts.as_ref())
        .map_err(refused)
}

/// Air-gapped step 2 with an unlocked seed (zero network sockets): checks and signs a request.
///
/// - `xcrunsigned2_`: the recipient is checked; the new-recipient shield
///   ([`crate::recipient_shield::gate`]) judges the payment to that recipient, and remembers them once
///   it is signed.
/// - `xcrunsigned1_`: **REFUSED by default (`16 H-03`)** because the recipient cannot be verified
///   offline. Call [`cli_cold_sign_offline_with_seed_allow_unchecked`] only with explicit user
///   override.
/// - `xcrclaimreq1_`: claims of this wallet's private payments into its own Account, signed
///   with its stealth spend key.
pub fn cli_cold_sign_offline_with_seed(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<ColdSignOutput> {
    cli_cold_sign_offline_inner(seed, request_text, contacts, false)
}

/// Explicit opt-in variant of [`cli_cold_sign_offline_with_seed`] that permits signing legacy
/// `xcrunsigned1_` requests whose recipient cannot be verified offline (`16 H-03`).
pub fn cli_cold_sign_offline_with_seed_allow_unchecked(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<ColdSignOutput> {
    cli_cold_sign_offline_inner(seed, request_text, contacts, true)
}

fn cli_cold_sign_offline_inner(
    seed: &[u8; 32],
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
    allow_unchecked: bool,
) -> io::Result<ColdSignOutput> {
    let (active_addr, active_kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    cli_cold_sign_offline_with_account(
        seed,
        active_addr,
        active_kp,
        request_text,
        contacts,
        allow_unchecked,
    )
}

fn cli_cold_sign_offline_with_account(
    seed: &[u8; 32],
    active_addr: Address,
    mut active_kp: xcr_crypto::Keypair,
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
    allow_unchecked: bool,
) -> io::Result<ColdSignOutput> {
    let request = read_cold_request(request_text)?;
    // `HI-31`: Resolve canonical rotated account BEFORE reviewing so BOTH Transfer AND Claim work
    // seamlessly for rotated `SLH-DSA-256s` accounts!
    let review = request
        .review_for_account(active_addr, seed, contacts)
        .map_err(refused)?;
    let (short_code, private_address) = match &review.recipient {
        ColdReviewRecipient::Private {
            contact,
            short_code,
            private_address,
        } => (
            Some(contact.clone().unwrap_or_else(|| short_code.clone())),
            Some(private_address.clone()),
        ),
        _ => (None, None),
    };
    let shield_to = crate::recipient_shield::ShieldTo {
        text: short_code.as_deref(),
        private: private_address.as_deref(),
        address: None,
    };
    if request.transfer().is_some() {
        crate::recipient_shield::gate(seed, &shield_to, review.amount)?;
    }
    let chain = crate::cli_chain();
    let signature = match &request {
        ColdSignRequest::Transfer(r) => {
            let signed = r
                .transfer
                .sign_offline_with_keypair(&chain, active_addr, &mut active_kp)
                .map_err(refused)?;
            xcr_sdk::ColdSignature::Transfer(signed)
        }
        ColdSignRequest::UncheckedTransfer(u) => {
            if !allow_unchecked {
                return Err(refused(ColdSignError::RecipientMismatch));
            }
            let signed = u
                .sign_offline_with_keypair(&chain, active_addr, &mut active_kp)
                .map_err(refused)?;
            xcr_sdk::ColdSignature::Transfer(signed)
        }
        ColdSignRequest::Claim(c) => {
            let signed = c
                .sign_offline_for_account(&chain, active_addr, seed)
                .map_err(refused)?;
            xcr_sdk::ColdSignature::Claims(signed)
        }
    };
    if review.recipient_checked() && request.transfer().is_some() {
        crate::recipient_shield::remember_paid(seed, &shield_to)?;
    }
    Ok(ColdSignOutput {
        review,
        reply: signature.to_uri(),
        qr_parts: with_terminal_qr(signature.to_qr_parts()),
        request,
    })
}

/// Air-gapped step 2: [`cli_cold_sign_offline_with_seed`] for the wallet at `wallet_path`, with
/// its saved contacts and role-scoped `.accountbinding` (`HI-31`). Refuses legacy unchecked
/// `xcrunsigned1_` requests by default (`16 H-03`).
pub fn cli_cold_sign_offline(
    wallet_path: &WalletFile,
    request_text: &str,
) -> io::Result<ColdSignOutput> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let contacts = (!role.is_decoy()).then(|| wallet_contacts(wallet_path));
    let (active_addr, active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    cli_cold_sign_offline_with_account(
        seed.as_bytes(),
        active_addr,
        active_kp,
        request_text,
        contacts.as_ref(),
        false,
    )
}

/// Explicit opt-in variant of [`cli_cold_sign_offline`] allowing legacy `xcrunsigned1_` requests
/// (`16 H-03`).
pub fn cli_cold_sign_offline_allow_unchecked(
    wallet_path: &WalletFile,
    request_text: &str,
) -> io::Result<ColdSignOutput> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let contacts = (!role.is_decoy()).then(|| wallet_contacts(wallet_path));
    let (active_addr, active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    cli_cold_sign_offline_with_account(
        seed.as_bytes(),
        active_addr,
        active_kp,
        request_text,
        contacts.as_ref(),
        true,
    )
}

/// Online watch-only step 3, in memory: checks the air-gapped device's reply against `bundle`
/// and broadcasts it.
///
/// `signed_reply` is the whole `xcrsigned2_...` reply, or its `xcrpart1_...` QR parts in any
/// order, separated by spaces, commas or new lines. Nothing is sent unless the reply answers the
/// prepared transfer and carries a valid hybrid (or hybrid multisig) signature for its account;
/// `xcrsigned1_` replies are refused.
pub fn cold_broadcast(
    bundle: &ColdTransferBundle,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let refused = |e: ColdSignError| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("air-gapped reply refused: {e}"),
        )
    };
    let mut collector = bundle.reply_collector()?;
    let tx = match collector
        .add(&signed_reply.replace(',', " "))
        .map_err(refused)?
    {
        ColdReplyProgress::Complete(tx) => *tx,
        ColdReplyProgress::Partial { have, count } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the reply is incomplete: {have} of {count} QR parts given"),
            ));
        }
    };
    cold_submit(bundle, tx, node_addr)
}

/// Sends a transaction a [`ColdTransferBundle::reply_collector`] completed, with the bundle's
/// range proof, then announces the output so the recipient finds it.
pub fn cold_submit(
    bundle: &ColdTransferBundle,
    tx: Transaction,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let unsigned = bundle
        .unsigned()
        .ok_or_else(|| corrupt("transfer bundle does not hold a transfer request"))?;
    if tx.kind != unsigned.to_transaction_kind() {
        return Err(refused(ColdSignError::DifferentTransfer));
    }
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment: unsigned.value_commitment,
            bulletproof_672: bundle.bulletproof.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        let out = xcr_crypto::StealthOutput {
            one_time_address: unsigned.to_stealth,
            ephemeral_pub: bundle.ephemeral_pub,
            view_tag: unsigned.stealth_view_tag,
            kem_ciphertext: bundle.kem_ciphertext.clone(),
            janus_tag: bundle.janus_tag,
            out_ciphertext: bundle.out_ciphertext.clone(),
        };
        crate::transfers::announce_stealth_output_with_retry(
            node_addr,
            out.to_bytes(),
            bundle.encrypted_memo.clone(),
            *tx_id,
            out.one_time_address,
        )?;
    }
    Ok(resp)
}

/// Online watch-only step 3: [`cold_broadcast`] with the bundle saved at `bundle_path`.
pub fn cli_cold_broadcast(
    bundle_path: &Path,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cold_broadcast(
        &ColdTransferBundle::load(bundle_path)?,
        signed_reply,
        node_addr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_unchecked_transfer_is_refused_by_default_and_allowed_only_via_explicit_opt_in() {
        let seed = [0x71; 32];
        let kp = xcr_sdk::account_keypair(&seed);
        let unsigned = UnsignedColdTransfer {
            from: kp.address(),
            to_stealth: Address::from_bytes([0x88; 32]),
            stealth_view_tag: 0x42,
            amount: Amount::from_credits(10).unwrap(),
            fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            nonce: 0,
            value_commitment: [0x11; 32],
        };
        let legacy_uri = unsigned.to_uri();
        assert!(legacy_uri.starts_with(UnsignedColdTransfer::PREFIX));

        // 16 H-03: default offline signing MUST refuse unchecked `xcrunsigned1_`!
        let err = cli_cold_sign_offline_with_seed(&seed, &legacy_uri, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Explicit opt-in `_allow_unchecked` helper succeeds.
        let out =
            cli_cold_sign_offline_with_seed_allow_unchecked(&seed, &legacy_uri, None).unwrap();
        assert!(out.reply.starts_with(xcr_sdk::SignedColdTransfer::PREFIX));
        // Multisig share prefix uses canonical `xcrmsigshare1_` (`16 H-03`).
        assert_eq!(xcr_contracts::keys::MULTISIG_SHARE_PREFIX, "xcrmsigshare1_");
    }

    #[test]
    fn hi31_rotated_slh_dsa_256s_cold_transfer_and_cold_claim_round_trip() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_sdk::{ColdClaim, ColdClaimRequest, RotatedAccountBinding};

        let dir = std::env::temp_dir().join(format!(
            "xcr_hi31_cold_slh_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let cold_wf = WalletFile::new(dir.join("cold_slh.wallet"));
        let master = [0xC4; 32];
        crate::save_wallet_seed(&cold_wf, &master).unwrap();
        let net_seed = crate::wallet_file::cli_keys_seed(&master);
        let canonical_addr = Address::from_bytes([0xC5; 32]);
        crate::key_change::save_rotated_account_binding(
            cold_wf.path(),
            &RotatedAccountBinding {
                account_address: canonical_addr,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 2,
            },
        )
        .unwrap();
        crate::key_change::register_active_account_wallet(&net_seed, cold_wf.path().to_path_buf());

        let (exported_addr, exported_pk_hex) = cli_export_watch_pubkey_hex(&cold_wf).unwrap();
        assert_eq!(exported_addr, canonical_addr);
        let exported_pk = parse_watch_pubkey_hex(&exported_pk_hex).unwrap();
        assert_eq!(exported_pk.scheme, SignatureScheme::SlhDsa256s);
        assert_ne!(exported_pk.to_address(), canonical_addr);

        let recipient_meta = xcr_sdk::stealth_keypair(&[0xC6; 32]).meta_address();
        let mut ep = DatagramEndpoint::bind_loopback(0xc892, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, canonical_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(1_000).unwrap(),
                            nonce: 7,
                            daily_limit: Amount::from_credits(500).unwrap(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Cold transfer prepared for canonical rotated address + SLH-DSA-256s watch key.
        let bundle = cold_prepare_for_account(
            Some(canonical_addr),
            &exported_pk_hex,
            &recipient_meta.to_uri(),
            Amount::from_credits(5).unwrap(),
            Amount::from_bits(800),
            "rotated-cold-tx",
            [0x31; 32],
            node_addr,
        )
        .unwrap();
        assert_eq!(bundle.unsigned().unwrap().from, canonical_addr);

        // Air-gapped review + offline sign via WalletFile resolves `.accountbinding` first!
        let review = cli_cold_review(&cold_wf, &bundle.request_uri()).unwrap();
        assert_eq!(review.from, Some(canonical_addr));
        let signed_out = cli_cold_sign_offline(&cold_wf, &bundle.request_uri()).unwrap();
        let mut collector = bundle.reply_collector().unwrap();
        let ColdReplyProgress::Complete(tx) = collector.add(&signed_out.reply).unwrap() else {
            panic!("expected complete cold transfer reply");
        };
        assert_eq!(
            tx.signature_bytes.len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );

        // 2. Cold claim targeting canonical rotated address passes BOTH review & offline sign!
        let cold_meta = xcr_sdk::stealth_keypair(&net_seed).meta_address();
        let (stealth_out, tweak, _) =
            xcr_crypto::derive_stealth_output_with_memo_key(&cold_meta, &[0x41; 32]).unwrap();
        let claim_req = ColdClaimRequest::new(
            canonical_addr,
            vec![ColdClaim {
                one_time_address: stealth_out.one_time_address,
                stealth_tweak: tweak,
                amount: Amount::from_credits(3).unwrap(),
            }],
        )
        .unwrap();
        let claim_bundle = ColdClaimBundle {
            request: claim_req.clone(),
            account_key: exported_pk,
            spend_pub: cold_meta.spend_schnorr_pk,
        };
        let claim_roundtrip = ColdClaimBundle::from_text(&claim_bundle.to_text()).unwrap();
        assert_eq!(claim_roundtrip, claim_bundle);

        let claim_review = cli_cold_review(&cold_wf, &claim_req.to_uri()).unwrap();
        assert_eq!(claim_review.claims, 1);
        let claim_signed = cli_cold_sign_offline(&cold_wf, &claim_req.to_uri()).unwrap();
        let mut claim_collector = claim_bundle.reply_collector().unwrap();
        let xcr_sdk::ColdClaimReplyProgress::Complete(verified_claims) =
            claim_collector.add(&claim_signed.reply).unwrap()
        else {
            panic!("expected complete cold claim reply");
        };
        assert_eq!(verified_claims.len(), 1);
        assert_eq!(
            verified_claims[0].claim.one_time_address,
            stealth_out.one_time_address
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
