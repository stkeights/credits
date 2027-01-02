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

//! Standardized **`xcr:` Payment Request URIs** & **`xcr://claim#` Bearer Cash Voucher URIs**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcr:` payment request URI parsing/formatting, `xcr://claim#`
//!   bearer voucher codecs and claim derivation, decimal XCR parsing, and URL codecs now delegate
//!   to `xcr-protocol` (`xcr_contracts::payment_uri`); local QR code rendering wrappers remain here.

use xcr_contracts::payment_uri as proto;
use xcr_crypto::{StealthKeypair, StealthOutput};
use xcr_primitives::{Address, Amount, ChainDomain};

pub use xcr_contracts::payment_uri::{
    PAYMENT_URI_SCHEME, VOUCHER_EPH_DOMAIN, VOUCHER_URI_PREFIX, parse_decimal_xcr, url_decode,
    url_encode,
};

use crate::qr::{QrCode, QrError};

/// Parsed `xcr:` merchant or peer-to-peer payment request URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequestUri {
    /// Recipient `address/private:<hex>` URI, `@handle`, or merchant tag.
    pub recipient: String,
    /// Optional requested amount in `Amount` (`bits` / `chips` / `XCR`).
    pub amount: Option<Amount>,
    /// Optional merchant invoice reference (`POS-104`).
    pub invoice: Option<String>,
    /// Optional human-readable memo encrypted end-to-end via `XCR.STEALTH.MEMO_ENC.V1`.
    pub memo: Option<String>,
}

impl From<proto::PaymentRequestUri> for PaymentRequestUri {
    fn from(p: proto::PaymentRequestUri) -> Self {
        Self {
            recipient: p.recipient,
            amount: p.amount,
            invoice: p.invoice,
            memo: p.memo,
        }
    }
}

impl PaymentRequestUri {
    pub const SCHEME: &'static str = PAYMENT_URI_SCHEME;

    fn to_proto(&self) -> proto::PaymentRequestUri {
        proto::PaymentRequestUri {
            recipient: self.recipient.clone(),
            amount: self.amount,
            invoice: self.invoice.clone(),
            memo: self.memo.clone(),
        }
    }

    pub fn new(recipient: impl Into<String>) -> Self {
        proto::PaymentRequestUri::new(recipient).into()
    }

    pub fn with_amount(mut self, amount: Amount) -> Self {
        self.amount = Some(amount);
        self
    }

    pub fn with_invoice(mut self, invoice: impl Into<String>) -> Self {
        let s = invoice.into();
        if !s.trim().is_empty() {
            self.invoice = Some(s);
        }
        self
    }

    pub fn with_memo(mut self, memo: impl Into<String>) -> Self {
        let s = memo.into();
        if !s.trim().is_empty() {
            self.memo = Some(s);
        }
        self
    }

    /// Formats a canonical `xcr:<recipient>?chips=...&inv=...&memo=...` string.
    pub fn to_uri(&self) -> String {
        self.to_proto().to_uri()
    }

    /// Parses either a full `xcr:<recipient>?...` URI or a bare `address/private:...` URI.
    pub fn parse(input: &str) -> Option<Self> {
        proto::PaymentRequestUri::parse(input).map(Self::from)
    }

    /// Encodes this payment request directly into an ISO/IEC 18004 QR code.
    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }
}

/// Bearer "Cash Link" / Printable QR Gift Voucher (`xcr://claim#<64-hex-secret>?chips=...&memo=...`).
///
/// Locks funds into a deterministic one-time Curve25519 Schnorr stealth UTXO derived from
/// `secret`. Anyone who scans the QR code or opens the link can sweep the funds into their
/// own sovereign `Account` in `~250 ms` without prior wallet registration (and the creator can
/// reclaim unclaimed funds using the same link).
#[derive(Clone, PartialEq, Eq)]
pub struct BearerVoucher {
    pub secret: [u8; 32],
    pub amount: Option<Amount>,
    pub memo: Option<String>,
}

impl core::fmt::Debug for BearerVoucher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BearerVoucher")
            .field("secret", &"[redacted]")
            .field("amount", &self.amount)
            .field("memo", &self.memo)
            .finish()
    }
}

impl Drop for BearerVoucher {
    fn drop(&mut self) {
        xcr_secrets::wipe_bytes(&mut self.secret);
    }
}

impl From<proto::BearerVoucher> for BearerVoucher {
    fn from(v: proto::BearerVoucher) -> Self {
        Self {
            secret: v.secret,
            amount: v.amount,
            memo: v.memo.clone(),
        }
    }
}

impl BearerVoucher {
    pub const PREFIX: &'static str = VOUCHER_URI_PREFIX;

    fn to_proto(&self) -> proto::BearerVoucher {
        proto::BearerVoucher::new(self.secret, self.amount, self.memo.clone())
    }

    pub fn new(secret: [u8; 32], amount: Option<Amount>, memo: Option<String>) -> Self {
        Self {
            secret,
            amount,
            memo,
        }
    }

    /// Derives the deterministic `(StealthOutput, stealth_tweak, spend_pub)` locked by this voucher's secret
    /// so the redeemer can claim in `O(1)` without scanning all network stealth outputs.
    pub fn derive_claim_material(&self) -> (StealthOutput, [u8; 32], [u8; 32], StealthKeypair) {
        self.to_proto().derive_claim_material()
    }

    /// The memo key of this voucher's output: the funding payment's Pedersen blinding, its
    /// Bulletproof seed and its sealed memo all derive from it, never from the `stealth_tweak` that the
    /// claim publishes (XCR-07).
    pub fn claim_memo_key(&self) -> [u8; 32] {
        self.to_proto().claim_memo_key()
    }

    /// Signs the hybrid claim sweeping this voucher into `claimant_account`:
    /// `(one_time_address, spend_pub, stealth_tweak, claim_signature)`.
    pub fn sign_claim_for(
        &self,
        chain: &ChainDomain,
        claimant_account: &Address,
    ) -> (Address, [u8; 32], [u8; 32], Vec<u8>) {
        self.to_proto().sign_claim_for(chain, claimant_account)
    }

    pub fn to_uri(&self) -> String {
        self.to_proto().to_uri()
    }

    pub fn parse(uri: &str) -> Option<Self> {
        proto::BearerVoucher::parse(uri).map(Self::from)
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::verify_stealth_claim;

    #[test]
    fn payment_uri_and_bearer_voucher_roundtrip_and_qr() {
        let kp = StealthKeypair::from_seed(&[0x55; 32]);
        let req = PaymentRequestUri::new(kp.meta_address().to_uri())
            .with_amount(Amount::from_chips(495).unwrap())
            .with_invoice("POS-900")
            .with_memo("2x Espresso & Croissant");
        let uri_str = req.to_uri();
        let parsed = PaymentRequestUri::parse(&uri_str).unwrap();
        assert_eq!(parsed, req);
        // A full request with a hybrid stealth address (2,508-character address) fits one QR code
        // (a high version; the encoder supports up to 40). A @handle request stays small.
        let qr = parsed.to_qr_code().unwrap();
        assert!(qr.version() > 30, "version {}", qr.version());
        let by_handle = PaymentRequestUri::new("@cafe.xcr".to_owned())
            .with_amount(Amount::from_chips(495).unwrap())
            .with_invoice("POS-900");
        assert!(by_handle.to_qr_code().is_ok());

        let voucher = BearerVoucher::new(
            [0xAB; 32],
            Amount::from_credits(10),
            Some("Welcome to Credits!".to_owned()),
        );
        let v_uri = voucher.to_uri();
        let v_parsed = BearerVoucher::parse(&v_uri).unwrap();
        assert_eq!(v_parsed, voucher);
        assert!(v_parsed.to_qr_code().is_ok());

        let claimant = Address::from_bytes([0x77; 32]);
        let (ot_addr, _spend_pub, _stealth_tweak, claim_bytes) =
            v_parsed.sign_claim_for(&crate::TEST_CHAIN, &claimant);
        let claim = xcr_crypto::StealthClaim::from_bytes(&claim_bytes).unwrap();
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &ot_addr,
            &claimant,
            &claim,
        ));
    }
}
