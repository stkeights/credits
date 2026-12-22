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

//! **Merchant checkout**: covered-fee requests, pay buttons, and local-currency invoices.
//!
//! ## Covered fees
//!
//! A shop (or a friend helping someone new) pays the customer's network fee. The customer's
//! wallet makes a one-off [`LimitedKeyGrant`] whose limit is exactly the payment, payable only to
//! the shop and valid for an hour, signs the payment with it, and hands the shop the result as
//! a [`FeeCoverRequest`] (`xcrfeecover1_…`). The shop adds its covered-fee signature and submits.
//!
//! Consensus counts an uncovered fee against the key's limit, and this key's limit is the
//! payment itself, so the payment can only ever settle with someone else paying the fee: the
//! customer pays exactly the amount, to exactly that shop, or nothing.
//!
//! A shop's payment link says it covers the fee with a `cover=` parameter naming where the
//! wallet posts the request: `xcr:<shop address>?amount=4.95&memo=Coffee&cover=http://shop/api/cover-fee`.

use xcr_contracts::key_rotation::{AccountKeys, NotRotated};
use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, MIN_BASE_FEE_BITS};

use crate::hex::{hex_decode, hex_encode};
use crate::http_client::{json_escape, parse_json};
use crate::payment_uri::{url_decode, url_encode};
use crate::session_keys::{LimitedKeyGrant, limited_key_spend_digest};

/// How long a covered-fee request stays valid.
pub const FEE_COVER_WINDOW_SECS: u64 = 3_600;
/// Longest invoice reference a covered-fee request carries.
pub const MAX_FEE_COVER_INVOICE_BYTES: usize = 64;
/// Default weight-scaled fee cap bound by [`FeeCoverRequest::build`], covering an
/// `ExecuteLimitedKey` request with three hybrid signatures (grant, session spend, and sponsor).
pub const DEFAULT_FEE_COVER_CAP_BITS: u128 = MIN_BASE_FEE_BITS * 34;

/// A customer's payment, signed with a one-off limited key, waiting for someone to cover its fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeCoverRequest {
    /// Public grant (no secret): limit = `amount`, payable only to `recipient`.
    pub grant: LimitedKeyGrant,
    pub recipient: Address,
    pub amount: Amount,
    pub fee_cap: Amount,
    pub spend_salt: [u8; 16],
    /// The one-off key's signature over the spend.
    pub spend_sig: Vec<u8>,
    /// The shop's invoice reference, if the link had one.
    pub invoice: String,
}

impl FeeCoverRequest {
    pub const PREFIX: &'static str = xcr_crypto::FEE_COVER_REQUEST_PREFIX;

    /// Signs a payment of `amount` to `recipient` that only settles if someone covers its fee
    /// (binding [`DEFAULT_FEE_COVER_CAP_BITS`] as `fee_cap`).
    pub fn build(
        chain: &ChainDomain,
        owner_seed: &[u8; 32],
        recipient: Address,
        amount: Amount,
        invoice: &str,
        now_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        Self::build_with_fee_cap(
            chain,
            owner_seed,
            recipient,
            amount,
            Amount::from_bits(DEFAULT_FEE_COVER_CAP_BITS),
            invoice,
            now_unix,
            entropy,
        )
    }

    /// Like [`Self::build`], binding an explicit `fee_cap` into `limited_key_spend_digest`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_with_fee_cap(
        chain: &ChainDomain,
        owner_seed: &[u8; 32],
        recipient: Address,
        amount: Amount,
        fee_cap: Amount,
        invoice: &str,
        now_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::wallet_keys::account_keypair(owner_seed);
        let owner = owner_kp.address();
        Self::build_for_account(
            chain,
            owner,
            &mut owner_kp,
            recipient,
            amount,
            fee_cap,
            invoice,
            now_unix,
            entropy,
        )
    }

    /// Signs a covered-fee payment for an explicit canonical `owner` and active signing keypair
    /// `owner_kp` (supporting rotated `SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, and
    /// Genesis `Hybrid65` accounts with an explicit weight-scaled `fee_cap`; `DA-C4-05`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        recipient: Address,
        amount: Amount,
        fee_cap: Amount,
        invoice: &str,
        now_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        if amount.is_zero() {
            return Err("enter an amount");
        }
        let invoice = invoice.trim();
        if invoice.len() > MAX_FEE_COVER_INVOICE_BYTES {
            return Err("invoice reference is too long");
        }
        let grant = LimitedKeyGrant::issue_for_account(
            chain,
            owner,
            owner_kp,
            amount,
            Some(recipient),
            now_unix.saturating_add(FEE_COVER_WINDOW_SECS),
            entropy,
        )?;
        let mut spend_salt = [0u8; 16];
        spend_salt
            .copy_from_slice(&domain_hash("XCR.COVERED_FEE.SPEND_SALT.V1", &[&entropy]).0[..16]);
        let (_, spend_sig) =
            grant.sign_session_spend(chain, recipient, amount, fee_cap, spend_salt)?;
        Ok(Self {
            grant: grant.public_grant(),
            recipient,
            amount,
            fee_cap,
            spend_salt,
            spend_sig,
            invoice: invoice.to_owned(),
        })
    }

    /// Who is paying.
    pub fn payer(&self) -> Address {
        self.grant.owner
    }

    pub fn spend_id(&self, chain: &ChainDomain) -> Hash32 {
        limited_key_spend_digest(
            chain,
            &self.grant.session_id,
            &self.recipient,
            self.amount,
            self.fee_cap,
            &self.spend_salt,
        )
    }

    /// Checks everything a fee coverer relies on before signing: the grant is the payer's, its
    /// limit is exactly this payment to exactly this recipient (so nothing else can be drawn
    /// from it), it hasn't expired, and the payment is signed by its key.
    pub fn check(&self, chain: &ChainDomain, now_unix: u64) -> Result<(), &'static str> {
        self.check_in(&NotRotated, chain, now_unix)
    }

    /// [`Self::check`], verifying the payer's grant signature against ledger `keys` (supporting
    /// rotated `SLH-DSA-256s`, `HybridMlDsa87`, `SlhDsa`, and `HybridMultisig` accounts;
    /// `DA-C4-05`).
    pub fn check_in(
        &self,
        keys: &dyn AccountKeys,
        chain: &ChainDomain,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if !self.grant.verify_grant_in(keys, chain) {
            return Err("the payment's key isn't signed by the payer");
        }
        if self.grant.allowed_recipient != Some(self.recipient) {
            return Err("the payment's key isn't tied to this recipient");
        }
        if self.grant.max_spend != self.amount || self.amount.is_zero() {
            return Err("the payment's key allows more than this payment");
        }
        if now_unix > self.grant.expiry_unix {
            return Err("this request has expired; ask for a new one");
        }
        if self.grant.expiry_unix > now_unix.saturating_add(FEE_COVER_WINDOW_SECS + 300) {
            return Err("this request stays valid for too long");
        }
        let sig = Signature::from_bytes(&self.spend_sig).ok_or("malformed payment signature")?;
        if !self
            .grant
            .session_pubkey
            .verify(self.spend_id(chain).as_bytes(), &sig)
        {
            return Err("the payment signature doesn't match");
        }
        Ok(())
    }

    /// Peeks the `(payer, payer_pubkey)` header from raw [`Self::to_bytes`] without running full
    /// signature verification so a wallet or gateway can fetch `GetKeyRecord(payer)` when the
    /// payer's account has rotated (`DA-C4-05`).
    pub fn peek_payer_and_pubkey_from_bytes(raw: &[u8]) -> Option<(Address, PublicKey)> {
        let glen = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?) as usize;
        if !(97..=LimitedKeyGrant::MAX_RAW_LEN).contains(&glen) {
            return None;
        }
        let grant_raw = raw.get(4..4usize.checked_add(glen)?)?;
        let payer = Address::from_bytes(grant_raw[32..64].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(grant_raw[64])?;
        let merkle_root = Hash32::from_bytes(grant_raw[65..97].try_into().ok()?);
        Some((
            payer,
            PublicKey {
                scheme,
                merkle_root,
            },
        ))
    }

    /// Peeks `(payer, payer_pubkey)` from an `xcrfeecover1_…` code (`DA-C4-05`).
    pub fn peek_payer_and_pubkey_from_code(code: &str) -> Option<(Address, PublicKey)> {
        let raw = hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?;
        Self::peek_payer_and_pubkey_from_bytes(&raw)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let g = self.grant.public_grant().to_bytes();
        let mut out = Vec::with_capacity(g.len() + 160);
        out.extend_from_slice(&(g.len() as u32).to_le_bytes());
        out.extend_from_slice(&g);
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(&self.fee_cap.bits().to_le_bytes());
        out.extend_from_slice(&self.spend_salt);
        out.extend_from_slice(&(self.spend_sig.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.spend_sig);
        out.push(self.invoice.len() as u8);
        out.extend_from_slice(self.invoice.as_bytes());
        out
    }

    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], verifying the payer's grant against ledger `keys` (`DA-C4-05`).
    pub fn from_bytes_in(keys: &dyn AccountKeys, chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
            let s = raw.get(*pos..pos.checked_add(n)?)?;
            *pos += n;
            Some(s)
        };
        let glen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
        if glen > LimitedKeyGrant::MAX_RAW_LEN {
            return None;
        }
        let grant = LimitedKeyGrant::from_bytes_in(keys, chain, take(&mut pos, glen)?)?;
        if grant.session_secret.is_some() {
            return None;
        }
        let recipient = Address::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let amount = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
        let fee_cap = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
        let spend_salt: [u8; 16] = take(&mut pos, 16)?.try_into().ok()?;
        let slen = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?) as usize;
        if slen > xcr_crypto::MAX_AGILE_SIG_BYTES {
            return None;
        }
        let spend_sig = take(&mut pos, slen)?.to_vec();
        let ilen = *take(&mut pos, 1)?.first()? as usize;
        if ilen > MAX_FEE_COVER_INVOICE_BYTES {
            return None;
        }
        let invoice = String::from_utf8(take(&mut pos, ilen)?.to_vec()).ok()?;
        (pos == raw.len()).then_some(Self {
            grant,
            recipient,
            amount,
            fee_cap,
            spend_salt,
            spend_sig,
            invoice,
        })
    }

    pub fn to_code(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_code(chain: &ChainDomain, code: &str) -> Option<Self> {
        Self::from_code_in(&NotRotated, chain, code)
    }

    /// [`Self::from_code`], verifying the payer's grant against ledger `keys` (`DA-C4-05`).
    pub fn from_code_in(keys: &dyn AccountKeys, chain: &ChainDomain, code: &str) -> Option<Self> {
        Self::from_bytes_in(
            keys,
            chain,
            &hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?,
        )
    }
}

/// The value of `key` in an `xcr:` link's query, URL-decoded.
pub fn link_param(link: &str, key: &str) -> Option<String> {
    let (_, query) = link.trim().split_once('?')?;
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
        .filter(|v| !v.is_empty())
}

/// Where to post a covered-fee request, when a shop's payment link offers to cover the fee.
pub fn fee_cover_url(link: &str) -> Option<String> {
    link_param(link, "cover").filter(|u| u.starts_with("http://") || u.starts_with("https://"))
}

/// Adds a `cover=` parameter to a payment link.
pub fn with_fee_cover(link: &str, cover_url: &str) -> String {
    let sep = if link.contains('?') { '&' } else { '?' };
    format!("{link}{sep}cover={}", url_encode(cover_url))
}

/// The pay button format's name, in the JSON's `schema` field.
pub const PAY_BUTTON_SCHEMA: &str = "xcr-pay-button-v1";

/// One choice on a pay button: a label and the `xcr:` payment link it pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButtonAction {
    pub label: String,
    pub href: String,
}

/// A pay button: JSON a website serves (for example the gateway's `GET /api/pay-button`) that a
/// wallet opens, shows, and pays after the usual review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButton {
    pub title: String,
    pub description: String,
    pub label: String,
    /// Only `xcr:` payment links; anything else is dropped when reading.
    pub actions: Vec<PayButtonAction>,
}

impl PayButton {
    /// A button that pays `amount_xcr` (decimal text, e.g. `"5.00"`) to `target` with `label` as
    /// the note, plus a 1.00 XCR tip.
    pub fn standard(target: &str, amount_xcr: &str, label: &str) -> Self {
        let link = |amount: &str, memo: &str| {
            format!(
                "xcr:{}?amount={}&memo={}",
                target.trim(),
                url_encode(amount.trim()),
                url_encode(memo)
            )
        };
        Self {
            title: String::from("Pay with Credits"),
            description: format!("Pays {} XCR to {}", amount_xcr.trim(), target.trim()),
            label: format!("{} ({} XCR)", label.trim(), amount_xcr.trim()),
            actions: vec![
                PayButtonAction {
                    label: format!("Pay {} XCR", amount_xcr.trim()),
                    href: link(amount_xcr, label.trim()),
                },
                PayButtonAction {
                    label: String::from("Tip 1.00 XCR"),
                    href: link("1.00", "Tip"),
                },
            ],
        }
    }

    pub fn to_json(&self) -> String {
        let actions: Vec<String> = self
            .actions
            .iter()
            .map(|a| {
                format!(
                    r#"{{"label":"{}","href":"{}"}}"#,
                    json_escape(&a.label),
                    json_escape(&a.href)
                )
            })
            .collect();
        format!(
            r#"{{"schema":"{PAY_BUTTON_SCHEMA}","title":"{}","description":"{}","label":"{}","links":{{"actions":[{}]}}}}"#,
            json_escape(&self.title),
            json_escape(&self.description),
            json_escape(&self.label),
            actions.join(",")
        )
    }

    /// Reads a pay button's JSON. Also accepts the `xcr-pay_button-v1` name earlier gateways
    /// served. `None` if it isn't a pay button or has no `xcr:` action to pay.
    pub fn parse_json(json: &str) -> Option<Self> {
        let root = parse_json(json)?;
        let schema = root.object_field("schema")?.as_str()?;
        if schema != PAY_BUTTON_SCHEMA && schema != "xcr-pay_button-v1" {
            return None;
        }
        let actions_arr = root
            .object_field("links")?
            .object_field("actions")?
            .as_array()?;
        let mut actions = Vec::new();
        for item in actions_arr {
            if let Some(href) = item.object_field("href").and_then(|v| v.as_str())
                && href.starts_with("xcr:")
            {
                let label = item
                    .object_field("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Pay")
                    .to_owned();
                actions.push(PayButtonAction {
                    label,
                    href: href.to_owned(),
                });
            }
        }
        if actions.is_empty() {
            return None;
        }
        let field = |k: &str| {
            root.object_field(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned()
        };
        Some(Self {
            title: field("title"),
            description: field("description"),
            label: field("label"),
            actions,
        })
    }

    /// A one-action button for a bare `xcr:` payment link.
    pub fn from_link(link: &str) -> Option<Self> {
        let link = link.trim();
        if !link.starts_with("xcr:") {
            return None;
        }
        Some(Self {
            title: String::from("Payment link"),
            description: String::new(),
            label: String::new(),
            actions: vec![PayButtonAction {
                label: String::from("Pay"),
                href: link.to_owned(),
            }],
        })
    }
}

/// An invoice priced in a local currency and paid in XCR at the network's reference price:
/// `xcr:<recipient>?price=15.00&currency=USD&inv=…&memo=…`. Wallets that don't know the format
/// see an ordinary payment link with no amount, so nothing is paid at a wrong amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCurrencyInvoice {
    pub recipient: String,
    /// Three capital letters, e.g. `USD` or `EUR`.
    pub currency: String,
    /// The price in cents (hundredths of the currency).
    pub fiat_cents: u64,
    pub invoice: Option<String>,
    pub memo: Option<String>,
}

impl LocalCurrencyInvoice {
    /// The reference price that converts it, e.g. `USD/XCR` (dollars per XCR).
    pub fn feed_id(&self) -> String {
        format!("{}/XCR", self.currency)
    }

    /// `15.00 USD`.
    pub fn price_text(&self) -> String {
        format!(
            "{}.{:02} {}",
            self.fiat_cents / 100,
            self.fiat_cents % 100,
            self.currency
        )
    }

    pub fn to_uri(&self) -> String {
        let mut s = format!(
            "xcr:{}?price={}.{:02}&currency={}",
            self.recipient.trim(),
            self.fiat_cents / 100,
            self.fiat_cents % 100,
            self.currency
        );
        if let Some(i) = self.invoice.as_ref().filter(|i| !i.is_empty()) {
            s.push_str(&format!("&inv={}", url_encode(i)));
        }
        if let Some(m) = self.memo.as_ref().filter(|m| !m.is_empty()) {
            s.push_str(&format!("&memo={}", url_encode(m)));
        }
        s
    }

    /// Reads an invoice link. `None` if it isn't one (no `price`/`currency`, a bad currency, or
    /// a price with more than two decimals).
    pub fn parse(link: &str) -> Option<Self> {
        let link = link.trim();
        let rest = link.strip_prefix("xcr:")?;
        let recipient = url_decode(rest.split('?').next()?);
        if recipient.is_empty() {
            return None;
        }
        let currency = link_param(link, "currency")?.to_ascii_uppercase();
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let fiat_cents = parse_cents(&link_param(link, "price")?)?;
        Some(Self {
            recipient,
            currency,
            fiat_cents,
            invoice: link_param(link, "inv").or_else(|| link_param(link, "invoice")),
            memo: link_param(link, "memo"),
        })
    }
}

/// `"15"`, `"15.5"` or `"15.00"` as cents; `None` for anything else, zero, or more than two
/// decimals.
pub fn parse_cents(s: &str) -> Option<u64> {
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty()
        || frac.len() > 2
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let frac_cents = match frac.len() {
        0 => 0,
        1 => frac.parse::<u64>().ok()? * 10,
        _ => frac.parse::<u64>().ok()?,
    };
    let cents = whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(frac_cents)?;
    (cents > 0).then_some(cents)
}

/// HTML a website pastes to show a pay button through a Credits gateway at `gateway_origin`
/// (e.g. `http://shop.example:8080`).
pub fn pay_button_embed_html(gateway_origin: &str, amount_xcr: &str, label: &str) -> String {
    let attr = |s: &str| {
        s.replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
    };
    format!(
        r#"<script src="{}/embed/xcr-checkout.js"></script>
<div class="xcr-pay-button" data-amount="{}" data-memo="{}"></div>"#,
        attr(gateway_origin.trim_end_matches('/')),
        attr(amount_xcr.trim()),
        attr(label.trim())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::account_keypair;

    #[test]
    fn fee_cover_request_round_trips_and_is_tied_to_one_payment() {
        let seed = [0x61; 32];
        let shop = Address::from_bytes([0x77; 32]);
        let now = 1_800_000_000;
        let amount = Amount::from_chips(495).unwrap();
        let req = FeeCoverRequest::build(
            &crate::TEST_CHAIN,
            &seed,
            shop,
            amount,
            "POS-7",
            now,
            [3; 32],
        )
        .unwrap();
        assert_eq!(req.payer(), account_keypair(&seed).address());
        assert!(
            req.grant.session_secret.is_none(),
            "the key's secret left the wallet"
        );
        assert_eq!(req.grant.max_spend, amount);
        assert!(req.check(&crate::TEST_CHAIN, now).is_ok());
        let code = req.to_code();
        assert!(code.starts_with(FeeCoverRequest::PREFIX));
        assert_eq!(
            FeeCoverRequest::from_code(&crate::TEST_CHAIN, &code),
            Some(req.clone())
        );

        // Expired.
        assert!(
            req.check(&crate::TEST_CHAIN, now + FEE_COVER_WINDOW_SECS + 1)
                .is_err()
        );
        // Pointed at someone else, or for a different amount: the signature no longer matches.
        let mut other = req.clone();
        other.recipient = Address::from_bytes([0x78; 32]);
        assert!(other.check(&crate::TEST_CHAIN, now).is_err());
        let mut more = req.clone();
        more.amount = Amount::from_chips(496).unwrap();
        assert!(more.check(&crate::TEST_CHAIN, now).is_err());
        // Trailing bytes are refused.
        let mut raw = req.to_bytes();
        raw.push(0);
        assert!(FeeCoverRequest::from_bytes(&crate::TEST_CHAIN, &raw).is_none());
    }

    #[test]
    fn links_carry_the_cover_url() {
        let pay =
            xcr_crypto::format_payable_address(&xcr_primitives::Address::from_bytes([0x01; 32]));
        let link = format!("xcr:{pay}?amount=4.95&memo=Coffee");
        assert_eq!(fee_cover_url(&link), None);
        let covered = with_fee_cover(&link, "http://shop.example:8080/api/cover-fee");
        assert_eq!(
            fee_cover_url(&covered).as_deref(),
            Some("http://shop.example:8080/api/cover-fee")
        );
        assert_eq!(link_param(&covered, "memo").as_deref(), Some("Coffee"));
        // Only web links count.
        assert_eq!(fee_cover_url("xcr:a?cover=file%3A%2F%2Fx"), None);
        // The covered link still pays the same recipient and amount.
        let p = crate::parse_recipient(&covered).unwrap();
        assert_eq!(p.amount, Some(Amount::from_chips(495).unwrap()));
    }

    #[test]
    fn pay_buttons_round_trip_and_only_pay_xcr_links() {
        let b = PayButton::standard("@cafe.xcr", "4.95", "Flat \"white\" & cake");
        let json = b.to_json();
        assert!(json.contains(r#""schema":"xcr-pay-button-v1""#));
        assert!(!json.to_lowercase().contains("blink"));
        let back = PayButton::parse_json(&json).unwrap();
        assert_eq!(back, b);
        // The pay action is an ordinary payment link with the amount and note.
        let p = crate::parse_recipient(&back.actions[0].href).unwrap();
        assert_eq!(p.amount, Some(Amount::from_chips(495).unwrap()));
        assert_eq!(p.memo.as_deref(), Some("Flat \"white\" & cake"));
        assert_eq!(p.recipient, crate::Recipient::Handle(String::from("@cafe")));

        // Earlier gateways' name still opens; links that aren't payments are dropped.
        let old = r#"{"schema":"xcr-pay_button-v1","title":"T","label":"L","links":{"actions":[{"label":"Evil","href":"javascript:alert(1)"},{"label":"Pay 1 XCR","href":"xcr:@a.xcr?amount=1"}]}}"#;
        let o = PayButton::parse_json(old).unwrap();
        assert_eq!(o.actions.len(), 1);
        assert_eq!(o.actions[0].label, "Pay 1 XCR");
        assert!(
            PayButton::parse_json(
                r#"{"schema":"other","links":{"actions":[{"label":"x","href":"xcr:a"}]}}"#
            )
            .is_none()
        );
        assert!(PayButton::from_link("xcr:@a.xcr?amount=1").is_some());
        assert!(PayButton::from_link("https://a").is_none());

        let html = pay_button_embed_html("http://shop:8080/", "4.95", "A \"B\"");
        assert!(html.contains(r#"src="http://shop:8080/embed/xcr-checkout.js""#));
        assert!(html.contains(r#"data-memo="A &quot;B&quot;""#));
    }

    #[test]
    fn local_currency_invoices_round_trip_and_stay_unpayable_elsewhere() {
        let inv = LocalCurrencyInvoice {
            recipient: String::from("@cafe.xcr"),
            currency: String::from("USD"),
            fiat_cents: 1_500,
            invoice: Some(String::from("T-12")),
            memo: Some(String::from("Lunch & tip")),
        };
        let uri = inv.to_uri();
        assert_eq!(LocalCurrencyInvoice::parse(&uri), Some(inv.clone()));
        assert_eq!(inv.feed_id(), "USD/XCR");
        assert_eq!(inv.price_text(), "15.00 USD");
        // A wallet that only knows ordinary links sees no amount to pay.
        let p = crate::parse_recipient(&uri).unwrap();
        assert_eq!(p.amount, None);

        assert_eq!(parse_cents("15"), Some(1_500));
        assert_eq!(parse_cents("15.5"), Some(1_550));
        assert_eq!(parse_cents("0.07"), Some(7));
        for bad in ["", "0", "1.234", "-1", "1,50", ".5", "1e3"] {
            assert_eq!(parse_cents(bad), None, "{bad}");
        }
        assert!(LocalCurrencyInvoice::parse("xcr:@a?price=1&currency=US").is_none());
        assert!(LocalCurrencyInvoice::parse("xcr:@a?price=1").is_none());
        assert!(LocalCurrencyInvoice::parse("xcr:@a?amount=1").is_none());
    }

    #[test]
    fn fee_cover_request_accepts_slh_dsa_256s_sized_sig_and_rejects_oversized() {
        let seed = [0x61; 32];
        let shop = Address::from_bytes([0x77; 32]);
        let now = 1_800_000_000;
        let amount = Amount::from_chips(495).unwrap();
        let mut req = FeeCoverRequest::build(
            &crate::TEST_CHAIN,
            &seed,
            shop,
            amount,
            "POS-SLH",
            now,
            [4; 32],
        )
        .unwrap();

        let mut slh_kp = crate::wallet_keys::slh_dsa_256s_account_keypair(&[0x44; 32]);
        req.spend_sig = crate::wallet_keys::sign_self_contained(&mut slh_kp, b"fee-cover-slh");
        assert_eq!(req.spend_sig.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        let parsed = FeeCoverRequest::from_bytes(&crate::TEST_CHAIN, &req.to_bytes())
            .expect("SLH-DSA-256s-sized FeeCoverRequest spend_sig must decode cleanly");
        assert_eq!(parsed, req);

        req.spend_sig = vec![0xaa; xcr_crypto::MAX_AGILE_SIG_BYTES + 1];
        assert!(FeeCoverRequest::from_bytes(&crate::TEST_CHAIN, &req.to_bytes()).is_none());
    }
}
