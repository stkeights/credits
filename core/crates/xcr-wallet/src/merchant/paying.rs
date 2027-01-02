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

//! Paying with a receipt: reading the shop's link, then paying privately or publicly.

use super::*;

/// A payment with a receipt.
pub struct PayWithReceipt<'a> {
    /// An address, `@handle`, or the shop's `xcr:` link (its amount and invoice win).
    pub to: &'a str,
    pub amount: Amount,
    pub memo: &'a str,
    pub travel_rule: Option<TravelRuleData>,
    /// Add a one-time return address so the shop can refund without a long-term address.
    pub return_address: bool,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidWithReceipt {
    pub message: String,
    pub tx_id: Hash32,
    pub amount: Amount,
    pub receipt_code: String,
    /// The shop took the receipt; nothing more to do.
    pub posted: bool,
}

/// What a link or address asks for, read before paying so the app can show the right form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptLink {
    pub recipient: String,
    pub amount: Option<Amount>,
    pub invoice: String,
    pub memo: String,
    /// Where the receipt is posted, if the link says.
    pub post_to: Option<String>,
    /// The payee asks for travel-rule details.
    pub wants_travel_rule: bool,
    /// The exchange's name, from the link.
    pub vasp: String,
    /// The payee is a public account (an exchange's deposit account).
    pub public_account: bool,
}

/// Reads a payment link (or a bare address) for its receipt parameters under the active network's
/// SSRF & HTTPS policy ([`crate::wallet_http::HttpPolicy::for_active_network`]).
pub fn read_receipt_link(to: &str) -> Result<ReceiptLink, String> {
    read_receipt_link_with_policy(to, crate::wallet_http::HttpPolicy::for_active_network())
}

/// Like [`read_receipt_link`], with an explicit [`crate::wallet_http::HttpPolicy`] (e.g.
/// [`crate::wallet_http::HttpPolicy::allow_loopback`] for explicit local-dev merchant testing).
pub fn read_receipt_link_with_policy(
    to: &str,
    policy: crate::wallet_http::HttpPolicy,
) -> Result<ReceiptLink, String> {
    let t = to.trim();
    let parsed = parse_recipient(t).map_err(|e| e.to_string())?;
    let post_to = receipt_url(t);
    if let Some(ref url) = post_to {
        crate::wallet_http::validate_url(url, policy).map_err(|e| e.to_string())?;
    }
    let (invoice, memo) = match PaymentRequestUri::parse(t) {
        Some(req) => (
            req.invoice.unwrap_or_default(),
            req.memo.unwrap_or_default(),
        ),
        None => (String::new(), String::new()),
    };
    Ok(ReceiptLink {
        recipient: parsed.recipient.as_str().to_owned(),
        amount: parsed.amount,
        invoice,
        memo,
        post_to,
        wants_travel_rule: asks_travel_rule(t),
        vasp: link_vasp_name(t).unwrap_or_default(),
        public_account: matches!(parsed.recipient, Recipient::Account(_)),
    })
}

/// Pays `p.to` and hands over a sealed receipt. The payment is made first; if the shop can't be
/// reached afterwards the receipt is returned to share by hand, and the payment stands.
pub fn pay_with_receipt(
    seed: &[u8; 32],
    p: &PayWithReceipt<'_>,
    now_unix: u64,
    node: SocketAddr,
) -> Result<PaidWithReceipt, String> {
    let link = read_receipt_link(p.to)?;
    let amount =
        crate::transfers::reconcile_uri_amount(link.amount, p.amount).map_err(|e| e.to_string())?;
    if amount.is_zero() {
        return Err(String::from("Enter an amount."));
    }
    let mut travel_rule = p.travel_rule.clone();
    if let Some(t) = travel_rule.as_mut() {
        t.tidy();
        if t.beneficiary_vasp.is_empty() {
            t.beneficiary_vasp = link.vasp.clone();
        }
        t.check().map_err(|e| e.to_string())?;
    } else if link.wants_travel_rule {
        return Err(String::from(
            "This exchange asks for travel-rule details. Fill them in before paying.",
        ));
    }
    let note = if p.memo.trim().is_empty() {
        match (link.invoice.is_empty(), link.memo.is_empty()) {
            (false, false) => format!("{}: {}", link.invoice, link.memo),
            (false, true) => link.invoice.clone(),
            _ => link.memo.clone(),
        }
    } else {
        p.memo.trim().to_owned()
    };

    // Work out who the receipt is sealed to (with TOFU handle pinning) and preflight the remote
    // receipt endpoint BEFORE any money moves (`16 H-02`, `16 H-09`).
    let http_policy = crate::wallet_http::HttpPolicy::for_active_network();
    if let Some(ref url) = link.post_to {
        crate::wallet_http::preflight_endpoint(url, http_policy, HTTP_TIMEOUT).map_err(|e| {
            format!("Refusing to pay before merchant receipt endpoint is reachable: {e}")
        })?;
    }
    let (me, _, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let explicit_key = receipt_key(p.to)
        .map(|k| resolve_meta_for_seed(seed, &k, node))
        .transpose()?;
    let (payee_meta, account) = if link.public_account {
        if let Some(why) = crate::deposit_filter::check_before_paying_for_seed(
            seed,
            &me,
            &link.recipient,
            amount,
            node,
        ) {
            return Err(why);
        }
        let account = crate::transfers::cli_resolve_account_address_for_seed(
            seed,
            None,
            &link.recipient,
            node,
        )
        .map_err(|e| net_err(&e))?;
        (None, Some(account))
    } else {
        (
            Some(resolve_meta_for_seed(seed, &link.recipient, node)?),
            None,
        )
    };
    let seal_to = explicit_key
        .or_else(|| payee_meta.clone())
        .ok_or_else(|| {
            String::from(
                "This is a public address with no key to seal a receipt to. Ask the exchange for its deposit link (it includes one).",
            )
        })?;

    let return_address = if p.return_address {
        let own = xcr_sdk::stealth_keypair(seed).meta_address();
        let label = if link.invoice.is_empty() {
            String::from("Refund")
        } else {
            format!("Refund: {}", link.invoice)
        };
        let mut ra_entropy = xcr_crypto::os_random_32();
        let ra = ReturnAddress::new(&own, ra_entropy, &label);
        xcr_sdk::wipe_bytes(&mut ra_entropy);
        Some(ra.ok_or("Couldn't make a return address.")?)
    } else {
        None
    };

    let payment = match (payee_meta, account) {
        (Some(meta), _) => pay_private(seed, &meta, amount, &note, node)?,
        (None, Some(to)) => pay_public(seed, &to, &link.recipient, amount, now_unix, node)?,
        (None, None) => unreachable!("one of the two is set"),
    };
    let receipt = PaymentReceipt {
        created_unix: now_unix,
        invoice: link.invoice.chars().take(64).collect(),
        payment,
        iso20022: None,
        travel_rule,
        return_address,
    };
    let tx_id = receipt.id(&crate::cli_chain());
    let mut seal_entropy = xcr_crypto::os_random_32();
    let code_res = receipt.seal(&seal_to, seal_entropy);
    xcr_sdk::wipe_bytes(&mut seal_entropy);
    let code = code_res.map_err(|e| e.to_string())?;

    let shown = amount.format_display();
    let Some(url) = link.post_to else {
        return Ok(PaidWithReceipt {
            message: format!("Paid {shown}. Copy the receipt and send it to the shop."),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        });
    };
    if let Err(e) = crate::wallet_http::validate_url(&url, http_policy) {
        return Ok(PaidWithReceipt {
            message: format!(
                "Paid {shown}, but refused to post receipt over unsafe URL ({e}). Copy it and send it to them."
            ),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        });
    }
    match http_request("POST", &url, Some(&code), HTTP_TIMEOUT) {
        Ok((200, body)) if json_bool_field(&body, "accepted") == Some(true) => {
            Ok(PaidWithReceipt {
                message: format!("Paid {shown}. The shop has your receipt."),
                tx_id,
                amount,
                receipt_code: code,
                posted: true,
            })
        }
        Ok((_, body)) => Ok(PaidWithReceipt {
            message: format!(
                "Paid {shown}, but the shop didn't take the receipt ({}). Copy it and send it to them.",
                json_string_field(&body, "error")
                    .unwrap_or_else(|| String::from("no reason given"))
            ),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        }),
        Err(e) => Ok(PaidWithReceipt {
            message: format!(
                "Paid {shown}, but the shop couldn't be reached ({e}). Copy the receipt and send it to them."
            ),
            tx_id,
            amount,
            receipt_code: code,
            posted: false,
        }),
    }
}

/// Resolves a private address, short code or `@handle` with TOFU handle pinning bound to `seed`
/// (`16 H-02`).
pub(super) fn resolve_meta_for_seed(
    seed: &[u8; 32],
    text: &str,
    node: SocketAddr,
) -> Result<StealthMetaAddress, String> {
    crate::transfers::resolve_recipient_destination_for_seed(seed, None, text.trim(), node)
        .map(|(meta, _, _)| meta)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidInput
                || e.kind() == io::ErrorKind::PermissionDenied
            {
                e.to_string()
            } else {
                net_err(&e)
            }
        })
}

/// Resolves a private address, short code or `@handle` with TOFU handle pinning (`16 H-02`).
#[allow(dead_code)]
pub(super) fn resolve_meta(text: &str, node: SocketAddr) -> Result<StealthMetaAddress, String> {
    let mut lookup = |name: &str| lookup_onchain_handle(name, node);
    xcr_sdk::resolve_stealth_target_for_network(
        text.trim(),
        None,
        Some(crate::cli_chain().chain_id),
        &mut lookup,
    )
    .map(|t| t.meta)
    .map_err(|e| match e {
        xcr_sdk::ResolveError::Lookup(_, e) => net_err(&e),
        other => other.to_string(),
    })
}

/// Pays `meta` privately and returns the evidence a receipt carries.
pub(super) fn pay_private(
    seed: &[u8; 32],
    meta: &StealthMetaAddress,
    amount: Amount,
    note: &str,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    let private_address = meta.to_uri();
    let shield_to = crate::recipient_shield::ShieldTo {
        text: None,
        private: Some(&private_address),
        address: None,
    };
    crate::recipient_shield::gate(seed, &shield_to, amount).map_err(|e| e.to_string())?;
    let mut os_ent = xcr_crypto::os_random_32();
    let mut eph = domain_hash("XCR.RECEIPT.PAYMENT_EPHEMERAL.V1", &[seed, &os_ent]).0;
    xcr_sdk::wipe_bytes(&mut os_ent);
    let (output, mut stealth_tweak, mut memo_key) = derive_stealth_output_with_memo_key(meta, &eph)
        .ok_or("The recipient's private address has an invalid key.")?;
    xcr_sdk::wipe_bytes(&mut eph);
    xcr_sdk::wipe_bytes(&mut stealth_tweak);
    let sealed_memo = seal_stealth_memo_v2(&memo_key, note);
    xcr_sdk::wipe_bytes(&mut memo_key);
    let evidence = submit_private(seed, &output, sealed_memo, amount, node)?;
    crate::recipient_shield::remember_paid(seed, &shield_to).map_err(|e| e.to_string())?;
    Ok(evidence)
}

/// Sends a private payment of `amount` to a ready-made output and announces it with
/// `sealed_memo`, so the output's owner finds it with their ordinary scan.
pub(super) fn submit_private(
    seed: &[u8; 32],
    output: &StealthOutput,
    sealed_memo: Vec<u8>,
    amount: Amount,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    let (from, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let nonce = match rpc_call(
        node,
        &NodeRpcRequest::GetAccount { address: from },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::AccountInfo {
            found: true,
            nonce,
            balance,
            ..
        }) => {
            if balance < amount.saturating_add(fee()) {
                return Err(format!(
                    "Not enough in your wallet: this needs {} plus the {} fee.",
                    amount.format_display(),
                    fee().format_display()
                ));
            }
            nonce
        }
        Ok(_) => {
            return Err(String::from(
                "This wallet isn't registered on the network yet.",
            ));
        }
        Err(e) => return Err(net_err(&e)),
    };
    let mut entropy = xcr_crypto::os_random_32();
    let gamma = Scalar::hash_from_parts("XCR.RECEIPT.BP_GAMMA.V1", &[&entropy]);
    let mut bp_seed = domain_hash("XCR.RECEIPT.BP_SEED.V1", &[&entropy]).0;
    xcr_sdk::wipe_bytes(&mut entropy);
    let bp_res = BulletproofRange64::prove(amount, gamma, 64, &bp_seed);
    xcr_sdk::wipe_bytes(&mut bp_seed);
    let (v_commit, proof) = bp_res.ok_or("Couldn't make the payment's range proof.")?;
    let commitment = xcr_sdk::fast_transfer_commit_tag(&v_commit.to_bytes());
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: output.one_time_address,
        stealth_view_tag: output.view_tag,
        amount,
        fee: fee(),
        nonce,
        commitment,
        innocence_nullifier: None,
    };
    let expires_epoch = crate::cli_fast_transfer_expiry(node).map_err(|e| net_err(&e))?;
    let signed_tx = xcr_sdk::sign_fast_transaction_agile(
        &crate::cli_chain(),
        &mut kp,
        kind,
        Some(expires_epoch),
    )
    .map_err(|e| format!("Couldn't sign the payment: {e:?}"))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: signed_tx,
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: proof.to_bytes(),
        },
        RPC_TIMEOUT,
    )
    .map_err(|e| net_err(&e))?;
    let tx_id = match resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        } => tx_id,
        NodeRpcResponse::FastPayReceipt { message, .. } => {
            return Err(format!("The network refused the payment: {message}"));
        }
        other => return Err(format!("Unexpected reply from the network: {other:?}")),
    };
    crate::transfers::announce_stealth_output_with_retry(
        node,
        output.to_bytes(),
        sealed_memo,
        tx_id,
        output.one_time_address,
    )
    .map_err(|e| net_err(&e))?;
    Ok(PaymentEvidence::Private {
        from,
        amount,
        fee: fee(),
        nonce,
        commitment,
        output: output.clone(),
        expires_epoch: Some(expires_epoch),
    })
}

/// Pays a public account with the day's fee-free transfer.
pub(super) fn pay_public(
    seed: &[u8; 32],
    to: &Address,
    to_text: &str,
    amount: Amount,
    now_unix: u64,
    node: SocketAddr,
) -> Result<PaymentEvidence, String> {
    match cli_free_transfer_with_seed(seed, to_text, amount, now_unix, node) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        }) => Ok(PaymentEvidence::Public {
            tx_id: contract_id,
            from: crate::key_change::resolve_active_account_for_seed(seed).0,
            to: *to,
            amount,
        }),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(format!(
            "The network refused the transfer: {message}. Paying an exchange's public address uses the day's fee-free transfers; try again tomorrow, or ask for its private address."
        )),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}
