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

//! Paying when someone else covers the fee.

use super::*;

/// How long the wallet waits for a shop to answer a covered-fee request.
pub(super) const COVER_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

fn covered_fee_weight_cap(
    owner_scheme: xcr_crypto::SignatureScheme,
    sponsor_scheme: xcr_crypto::SignatureScheme,
) -> Amount {
    let owner_sig_len = crate::presigned::expected_self_contained_sig_len(owner_scheme);
    let sponsor_sig_len = crate::presigned::expected_self_contained_sig_len(sponsor_scheme);
    // Exact public `LimitedKeyGrant::to_bytes()` base length with `allowed_recipient = Some(...)`
    // is 206 bytes + `owner_sig_len`.
    let probe_grant_len = 206usize.saturating_add(owner_sig_len);
    let probe_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: vec![0u8; probe_grant_len],
        session_id: Hash32::ZERO,
        spend_id: Hash32::ZERO,
        recipient: Address::default(),
        amount: Amount::from_bits(1),
        fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
        spend_salt: [0u8; 16],
        actor_pubkey: xcr_crypto::PublicKey {
            scheme: xcr_crypto::SignatureScheme::AccountSchnorr25519,
            merkle_root: Hash32::ZERO,
        },
        actor_signature_bytes: vec![0u8; 65],
        sponsor: Some((
            Address::default(),
            xcr_crypto::PublicKey {
                scheme: sponsor_scheme,
                merkle_root: Hash32::ZERO,
            },
            vec![0u8; sponsor_sig_len],
        )),
    };
    crate::helpers::weight_scaled_fee(xcr_primitives::MIN_BASE_FEE_BITS, &probe_req).max(
        Amount::from_bits(xcr_sdk::merchant_checkout::DEFAULT_FEE_COVER_CAP_BITS),
    )
}

pub(super) fn build_fee_cover_request(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
    invoice: &str,
) -> Result<FeeCoverRequest, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let recipient =
        crate::transfers::cli_resolve_account_address_for_seed(seed, None, to, ctx.node)
            .map_err(|_| {
                format!(
                    "Couldn't find `{}` on the network. A covered-fee payment goes to a public address (address:…) or an @handle.",
                    to.trim()
                )
            })?;
    crate::recipient_shield::gate(
        seed,
        &crate::recipient_shield::ShieldTo::both(to, recipient),
        amount,
    )
    .map_err(|e| e.to_string())?;
    let (owner, mut owner_kp) = crate::helpers::active_account_for_seed(seed);
    let sponsor_scheme = crate::key_change::cli_key_record(&recipient, ctx.node)
        .ok()
        .flatten()
        .map_or(xcr_sdk::ACCOUNT_SCHEME, |r| r.active_pubkey.scheme);
    let fee_cap = covered_fee_weight_cap(owner_kp.public_key().scheme, sponsor_scheme);
    let mut entropy = xcr_crypto::os_random_32();
    let res = FeeCoverRequest::build_for_account(
        &crate::cli_chain(),
        owner,
        &mut owner_kp,
        recipient,
        amount,
        fee_cap,
        invoice,
        ctx.now_unix,
        entropy,
    )
    .map_err(str::to_owned);
    xcr_sdk::zeroize_bytes(&mut entropy);
    res
}

/// The recipient part of an `xcr:` link (`xcr:<recipient>?…`), or the text itself.
pub(super) fn link_recipient(link: &str) -> String {
    let t = link.trim();
    let t = t.strip_prefix("xcr:").unwrap_or(t);
    url_decode(t.split('?').next().unwrap_or(t))
}

/// What a shop's covered-fee link asks for, read without the network (for the review screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveredLink {
    pub recipient: String,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
    /// Who covers the fee: the host the wallet sends the signed payment to.
    pub cover_host: String,
}

/// Reads a covered-fee payment link. `Err` says what's wrong, in words for the screen.
pub fn read_covered_link(link: &str) -> Result<CoveredLink, String> {
    read_covered_link_with_policy(link, crate::wallet_http::HttpPolicy::for_active_network())
}

/// Like [`read_covered_link`], with an explicit [`crate::wallet_http::HttpPolicy`].
pub fn read_covered_link_with_policy(
    link: &str,
    policy: crate::wallet_http::HttpPolicy,
) -> Result<CoveredLink, String> {
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    crate::wallet_http::validate_url(&url, policy).map_err(|e| e.to_string())?;
    let parsed = xcr_sdk::parse_recipient(link).map_err(|e| e.to_string())?;
    if !matches!(
        parsed.recipient,
        xcr_sdk::Recipient::Account(_) | xcr_sdk::Recipient::Handle(_)
    ) {
        return Err("A covered-fee payment goes to a public address or an @handle.".into());
    }
    let after_scheme = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
    let cover_host = after_scheme
        .split('/')
        .next()
        .unwrap_or(after_scheme)
        .to_owned();
    Ok(CoveredLink {
        recipient: parsed.recipient.as_str().to_owned(),
        amount: parsed.amount,
        memo: parsed.memo,
        cover_host,
    })
}

/// Reads someone's covered-fee request and checks it, for the review screen (unrotated payers).
pub fn read_fee_cover_code(code: &str, now_unix: u64) -> Result<FeeCoverRequest, String> {
    let req = FeeCoverRequest::from_code(&crate::cli_chain(), code)
        .ok_or_else(|| String::from("That isn't a covered-fee request (xcrfeecover1_…)."))?;
    req.check(&crate::cli_chain(), now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    Ok(req)
}

/// Reads and verifies someone's covered-fee request against `node`, supporting rotated PQ payers
/// via `GetKeyRecord` (`DA-C4-05`).
pub fn read_fee_cover_code_for_node(
    code: &str,
    now_unix: u64,
    node: SocketAddr,
) -> Result<FeeCoverRequest, String> {
    let chain = crate::cli_chain();
    if let Some(req) = FeeCoverRequest::from_code(&chain, code) {
        req.check(&chain, now_unix)
            .map_err(|e| format!("Can't cover this request: {e}."))?;
        return Ok(req);
    }
    if let Some((payer, payer_pk)) = FeeCoverRequest::peek_payer_and_pubkey_from_code(code)
        && payer_pk.to_address() != payer
    {
        let keys = crate::key_change::rpc_account_keys_for(node, payer)
            .map_err(|e| format!("Couldn't check the payer's active key ({e})."))?;
        let req = FeeCoverRequest::from_code_in(&keys, &chain, code)
            .ok_or_else(|| String::from("That isn't a covered-fee request (xcrfeecover1_…)."))?;
        req.check_in(&keys, &chain, now_unix)
            .map_err(|e| format!("Can't cover this request: {e}."))?;
        return Ok(req);
    }
    Err(String::from(
        "That isn't a covered-fee request (xcrfeecover1_…).",
    ))
}

pub(super) fn pay_with_covered_fee(
    ctx: &PaymentsCtx<'_>,
    link: &str,
    amount: Amount,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    crate::wallet_http::require_safe_url(&url).map_err(|e| e.to_string())?;
    let invoice = xcr_sdk::merchant_checkout::link_param(link, "inv")
        .or_else(|| xcr_sdk::merchant_checkout::link_param(link, "invoice"))
        .unwrap_or_default();
    let invoice: String = invoice.chars().take(32).collect();
    let req = build_fee_cover_request(
        ctx,
        seed.as_bytes(),
        &link_recipient(link),
        amount,
        &invoice,
    )?;
    let (status, body) =
        crate::wallet_http::http_request("POST", &url, Some(&req.to_code()), COVER_HTTP_TIMEOUT)
            .map_err(|e| format!("Couldn't reach the shop: {e}"))?;
    let msg = json_string_field(&body, "message")
        .or_else(|| json_string_field(&body, "error"))
        .unwrap_or_else(|| format!("the shop answered {status}"));
    if status == 200 && json_bool_field(&body, "accepted") == Some(true) {
        Ok(format!(
            "Paid {} with the fee covered by the shop.",
            amount.format_display()
        ))
    } else {
        // Nothing was spent: without the shop's signature the payment can't settle.
        Err(format!("The shop didn't take the payment: {msg}"))
    }
}

/// Covers the fee of `req` from `coverer_seed`'s wallet and submits it. Used by the apps (a
/// friend covering someone's fee) and by the gateway (a shop covering its customers').
/// Supports both unrotated and rotated PQ payers and sponsors (`DA-C4-05`).
pub fn cover_fee_with_seed(
    coverer_seed: &[u8; 32],
    req: &FeeCoverRequest,
    now_unix: u64,
    node: SocketAddr,
) -> Result<String, String> {
    let chain = crate::cli_chain();
    if req.grant.owner_pubkey.to_address() == req.payer() {
        req.check(&chain, now_unix)
            .map_err(|e| format!("Can't cover this request: {e}."))?;
    } else {
        let keys = crate::key_change::rpc_account_keys_for(node, req.payer())
            .map_err(|e| format!("Couldn't check the payer's active key ({e})."))?;
        req.check_in(&keys, &chain, now_unix)
            .map_err(|e| format!("Can't cover this request: {e}."))?;
    }
    let spend_id = req.spend_id(&chain);
    let grant_bytes = req.grant.to_bytes();
    let fee = req.fee_cap;
    let (sp_addr, mut sp_kp) = crate::helpers::active_account_for_seed(coverer_seed);
    let sp_digest = xcr_sdk::fee_sponsorship::covered_fee_digest(&chain, &spend_id, fee);
    let sp_sig = xcr_sdk::sign_self_contained(&mut sp_kp, sp_digest.as_bytes());
    let sponsor = (sp_addr, sp_kp.public_key(), sp_sig);
    let rpc_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes,
        session_id: req.grant.session_id,
        spend_id,
        recipient: req.recipient,
        amount: req.amount,
        fee,
        spend_salt: req.spend_salt,
        actor_pubkey: req.grant.session_pubkey,
        actor_signature_bytes: req.spend_sig.clone(),
        sponsor: Some(sponsor),
    };
    let res = rpc_call(node, &rpc_req, RPC_TIMEOUT);
    receipt(res)?;
    Ok(format!(
        "Covered the fee: {} went from {} to {}.",
        req.amount.format_display(),
        req.payer().short_hex(),
        req.recipient.short_hex()
    ))
}
