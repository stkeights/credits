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

//! `xcrunsigned2_`: a cold transfer request the offline device checks before it signs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcrunsigned2_` URI/QR framing and memo normalization now delegate
//!   to `xcr-protocol` (`xcr_wire_protocol::cold_sign_wire`), while Pedersen commitment /
//!   Bulletproof output derivation and offline signing remain here.

use xcr_bulletproofs::PedersenCommitment;
use xcr_crypto::{
    Scalar, StealthMetaAddress, StealthOutput, derive_stealth_output_with_memo_key, domain_hash,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_wire_protocol::cold_sign_wire as wire;

pub use xcr_wire_protocol::cold_sign_wire::cold_memo;

use super::{ColdSignError, SignedColdTransfer, UnsignedColdTransfer};

/// Everything a cold transfer's output is made from, worked out the same way by the online
/// device that prepares it and the offline device that checks it.
#[derive(Clone, PartialEq, Eq)]
pub struct ColdPaymentOutput {
    /// The on-chain output header: one-time address, view tag, and what the recipient opens it
    /// with (the ephemeral key and the ML-KEM ciphertext, announced after the payment).
    pub stealth_output: StealthOutput,
    /// The output's claim witness.
    pub stealth_tweak: [u8; 32],
    /// The key the note to the recipient is sealed with, separate from `stealth_tweak` so claiming the
    /// payment never reveals the note.
    pub memo_key: [u8; 32],
    /// Blinding of the amount's value commitment.
    pub gamma: Scalar,
    /// `amount·B + gamma·H`: the commitment the range proof is for.
    pub value_commitment: [u8; 32],
    /// Seed of the range proof's own randomness (online device only).
    pub bulletproof_seed: [u8; 32],
}

impl core::fmt::Debug for ColdPaymentOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ColdPaymentOutput")
            .field("stealth_output", &self.stealth_output)
            .field("stealth_tweak", &"<redacted>")
            .field("memo_key", &"<redacted>")
            .field("gamma", &"<redacted>")
            .field("value_commitment", &self.value_commitment)
            .field("bulletproof_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for ColdPaymentOutput {
    fn drop(&mut self) {
        xcr_secrets::wipe_bytes(&mut self.stealth_tweak);
        xcr_secrets::wipe_bytes(&mut self.memo_key);
        xcr_secrets::wipe_bytes(&mut self.bulletproof_seed);
        self.gamma = Scalar::ZERO;
    }
}

/// Works out the output of a cold transfer of `amount` to `recipient` from the transfer's
/// `entropy` and the account's `nonce`. `None` if the recipient's keys are invalid.
pub fn derive_cold_payment_output(
    recipient: &StealthMetaAddress,
    entropy: &[u8; 32],
    amount: Amount,
    nonce: u64,
) -> Option<ColdPaymentOutput> {
    let (stealth_output, stealth_tweak, memo_key) =
        derive_stealth_output_with_memo_key(recipient, entropy)?;
    let nonce_le = nonce.to_le_bytes();
    // From the memo key, never from `stealth_tweak`, which the recipient publishes when claiming (XCR-07).
    let gamma = Scalar::hash_from_parts("XCR.COLD.GAMMA.V2", &[&memo_key, &nonce_le]);
    let bulletproof_seed = domain_hash("XCR.COLD.BP.V2", &[&memo_key, &nonce_le]).0;
    let value_commitment = PedersenCommitment::commit(amount, gamma).to_bytes();
    Some(ColdPaymentOutput {
        stealth_output,
        stealth_tweak,
        memo_key,
        gamma,
        value_commitment,
        bulletproof_seed,
    })
}

/// A cold transfer with everything the offline device needs to check who it pays
/// (`xcrunsigned2_<url-safe base64>`).
#[derive(Clone, PartialEq, Eq)]
pub struct ColdTransferRequest {
    /// The transfer as it is signed: exactly what an `xcrunsigned1_` request carries.
    pub transfer: UnsignedColdTransfer,
    /// Who it pays: their private address.
    pub recipient: StealthMetaAddress,
    /// The randomness the online device drew for this payment's one-time address.
    pub entropy: [u8; 32],
    /// The note sent to the recipient with the payment (at most 64 bytes, possibly empty).
    pub memo: String,
}

impl core::fmt::Debug for ColdTransferRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ColdTransferRequest")
            .field("transfer", &self.transfer)
            .field("recipient", &self.recipient)
            .field("entropy", &"<redacted>")
            .field("memo", &"<redacted>")
            .finish()
    }
}

impl Drop for ColdTransferRequest {
    fn drop(&mut self) {
        xcr_secrets::wipe_bytes(&mut self.entropy);
        xcr_secrets::wipe_string(&mut self.memo);
    }
}

impl From<wire::ColdTransferRequest> for ColdTransferRequest {
    fn from(mut r: wire::ColdTransferRequest) -> Self {
        Self {
            transfer: r.transfer.clone().into(),
            recipient: r.recipient.clone(),
            entropy: r.entropy,
            memo: std::mem::take(&mut r.memo),
        }
    }
}

impl ColdTransferRequest {
    pub const PREFIX: &'static str = wire::ColdTransferRequest::PREFIX;
    /// Recipient kind byte for a private (`address/private:`) address, the only kind a
    /// `FastTransfer` pays. Other values are reserved and refused.
    pub const RECIPIENT_PRIVATE: u8 = wire::ColdTransferRequest::RECIPIENT_PRIVATE;
    /// Shortest body: no note.
    pub const MIN_RAW_LEN: usize = wire::ColdTransferRequest::MIN_RAW_LEN;
    /// Longest body: a 64-byte note.
    pub const MAX_RAW_LEN: usize = wire::ColdTransferRequest::MAX_RAW_LEN;

    fn to_wire(&self) -> wire::ColdTransferRequest {
        wire::ColdTransferRequest {
            transfer: self.transfer.to_wire(),
            recipient: self.recipient.clone(),
            entropy: self.entropy,
            memo: self.memo.clone(),
        }
    }

    /// The online device's side: builds the request for a transfer of `amount` (plus `fee`) from
    /// `from` at `nonce` to `recipient`, and the output it pays, which the online device needs
    /// for the range proof and the announcement.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
    /// use xcr_sdk::{ColdTransferRequest, stealth_keypair};
    ///
    /// let recipient = stealth_keypair(&[0x22u8; 32]).meta_address();
    /// let (req, out) = ColdTransferRequest::prepare(
    ///     Address::from_bytes([0x11u8; 32]),
    ///     0,
    ///     recipient,
    ///     Amount::from_credits(1).unwrap(),
    ///     Amount::from_bits(MIN_BASE_FEE_BITS),
    ///     "invoice #42",
    ///     [0x33u8; 32],
    /// )
    /// .unwrap();
    /// let checked = req.check().unwrap();
    /// assert_eq!(checked.value_commitment, out.value_commitment);
    /// ```
    pub fn prepare(
        from: Address,
        nonce: u64,
        recipient: StealthMetaAddress,
        amount: Amount,
        fee: Amount,
        memo: &str,
        entropy: [u8; 32],
    ) -> Result<(Self, ColdPaymentOutput), ColdSignError> {
        amount
            .checked_add(fee)
            .ok_or(ColdSignError::AmountOverflow)?;
        let output = derive_cold_payment_output(&recipient, &entropy, amount, nonce)
            .ok_or(ColdSignError::RecipientMismatch)?;
        let transfer = UnsignedColdTransfer {
            from,
            to_stealth: output.stealth_output.one_time_address,
            stealth_view_tag: output.stealth_output.view_tag,
            amount,
            fee,
            nonce,
            value_commitment: output.value_commitment,
        };
        let request = Self {
            transfer,
            recipient,
            entropy,
            memo: cold_memo(memo),
        };
        Ok((request, output))
    }

    /// Works the output out again from the recipient, entropy, amount and nonce, and refuses
    /// the request unless it is the output the transfer names: the same one-time address and
    /// view tag ([`ColdSignError::RecipientMismatch`]) and the same value commitment
    /// ([`ColdSignError::AmountMismatch`]).
    pub fn check(&self) -> Result<ColdPaymentOutput, ColdSignError> {
        let t = &self.transfer;
        t.amount
            .checked_add(t.fee)
            .ok_or(ColdSignError::AmountOverflow)?;
        if self.memo != cold_memo(&self.memo) {
            return Err(ColdSignError::NotARequest);
        }
        let output = derive_cold_payment_output(&self.recipient, &self.entropy, t.amount, t.nonce)
            .ok_or(ColdSignError::RecipientMismatch)?;
        if output.stealth_output.one_time_address != t.to_stealth
            || output.stealth_output.view_tag != t.stealth_view_tag
        {
            return Err(ColdSignError::RecipientMismatch);
        }
        if output.value_commitment != t.value_commitment {
            return Err(ColdSignError::AmountMismatch);
        }
        Ok(output)
    }

    /// Checks the request ([`Self::check`]) and signs its transfer
    /// ([`UnsignedColdTransfer::sign_offline`]).
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdTransfer, ColdSignError> {
        self.check()?;
        self.transfer.sign_offline(chain, master_seed)
    }

    /// `xcrunsigned2_<url-safe base64 body>`.
    pub fn to_uri(&self) -> String {
        self.to_wire().to_uri()
    }

    /// Reads a whole `xcrunsigned2_` request. Only its form is checked here; what it pays is
    /// checked by [`Self::check`].
    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        wire::ColdTransferRequest::from_uri(uri).map(Self::from)
    }

    /// The request as numbered `xcrpart1_` parts to show as QR codes one after another (three).
    /// The offline device reads them in any order with a [`super::ColdRequestCollector`].
    pub fn to_qr_parts(&self) -> Vec<String> {
        self.to_wire().to_qr_parts()
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn cold_transfer_request_and_output_debug_redact_secrets() {
        let recipient = xcr_crypto::StealthKeypair::from_seed(&[0x31; 32]).meta_address();
        let entropy = [0xABu8; 32];
        let secret_memo = "super-confidential-cold-memo-8841";
        let (req, out) = ColdTransferRequest::prepare(
            Address::from_bytes([0x11; 32]),
            7,
            recipient,
            Amount::from_credits(2).unwrap(),
            Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            secret_memo,
            entropy,
        )
        .unwrap();
        let req_dbg = format!("{req:?}");
        assert!(req_dbg.contains("<redacted>"), "{req_dbg}");
        assert!(!req_dbg.contains(secret_memo), "memo leaked: {req_dbg}");
        assert!(
            !req_dbg.contains("171, 171, 171"),
            "entropy leaked: {req_dbg}"
        );

        let out_dbg = format!("{out:?}");
        let tweak_frag = format!(
            "{}, {}, {}",
            out.stealth_tweak[0], out.stealth_tweak[1], out.stealth_tweak[2]
        );
        let memo_key_frag = format!(
            "{}, {}, {}",
            out.memo_key[0], out.memo_key[1], out.memo_key[2]
        );
        let bp_frag = format!(
            "{}, {}, {}",
            out.bulletproof_seed[0], out.bulletproof_seed[1], out.bulletproof_seed[2]
        );
        assert!(
            out_dbg.contains("stealth_tweak: \"<redacted>\""),
            "{out_dbg}"
        );
        assert!(out_dbg.contains("memo_key: \"<redacted>\""), "{out_dbg}");
        assert!(
            out_dbg.contains("bulletproof_seed: \"<redacted>\""),
            "{out_dbg}"
        );
        assert!(
            !out_dbg.contains(&tweak_frag),
            "stealth_tweak leaked: {out_dbg}"
        );
        assert!(
            !out_dbg.contains(&memo_key_frag),
            "memo_key leaked: {out_dbg}"
        );
        assert!(
            !out_dbg.contains(&bp_frag),
            "bulletproof_seed leaked: {out_dbg}"
        );
    }
}
