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

//! **Claiming private payments for a cold wallet** (`xcrclaimreq1_` request, `xcrclaimsig1_`
//! reply).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcrview1_`, `xcrclaimreq1_`, and `xcrclaimsig1_` wire framing now
//!   delegates to `xcr-protocol` (`xcr_wire_protocol::cold_sign_wire`), while local offline
//!   stealth ownership checks, signing, and reply verification remain here.

use xcr_crypto::{StealthClaim, stealth_v3_one_time_address, verify_stealth_claim};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_wire_protocol::cold_sign_wire as wire;

pub use xcr_wire_protocol::cold_sign_wire::{
    ColdClaim, MAX_COLD_CLAIMS, SignedColdClaims, VIEW_KEY_PREFIX, view_key_from_uri,
    view_key_to_uri,
};

use super::ColdSignError;
use crate::multipart_qr::{PartCollector, PartProgress, b64url_encode, parse_part};

/// The online device's request to claim up to [`MAX_COLD_CLAIMS`] private payments into
/// `claimant` (`xcrclaimreq1_<url-safe base64>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdClaimRequest(wire::ColdClaimRequest);

impl ColdClaimRequest {
    pub const PREFIX: &'static str = wire::ColdClaimRequest::PREFIX;

    /// A request to claim `claims` (one to [`MAX_COLD_CLAIMS`], no address twice) into
    /// `claimant`.
    pub fn new(claimant: Address, claims: Vec<ColdClaim>) -> Result<Self, ColdSignError> {
        wire::ColdClaimRequest::new(claimant, claims).map(Self)
    }

    /// The Account the payments go to.
    pub const fn claimant(&self) -> Address {
        self.0.claimant()
    }

    /// The payments to claim.
    pub fn claims(&self) -> &[ColdClaim] {
        self.0.claims()
    }

    /// What the payments hold together, as the online device reports it. `None` on overflow.
    pub fn total(&self) -> Option<Amount> {
        self.0.total()
    }

    /// The id a reply names: a hash of the whole request.
    pub fn id(&self) -> Hash32 {
        self.0.id()
    }

    pub fn to_uri(&self) -> String {
        self.0.to_uri()
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        wire::ColdClaimRequest::from_uri(uri).map(Self)
    }

    /// The request as `xcrpart1_` QR parts (a single code when it fits one).
    pub fn to_qr_parts(&self) -> Vec<String> {
        self.0.to_qr_parts()
    }

    /// The offline device's check for an explicit canonical `expected_account` (supporting rotated
    /// `SLH-DSA-256s` accounts whose canonical on-chain Account address is bound in
    /// `.accountbinding`): verifies the payments go into `expected_account`
    /// ([`ColdSignError::ClaimToAnotherAccount`]) and each one-time address belongs to
    /// `master_seed`'s stealth spend key ([`ColdSignError::NotYourPayment`]).
    pub fn check_for_account(
        &self,
        expected_account: Address,
        master_seed: &[u8; 32],
    ) -> Result<(), ColdSignError> {
        if expected_account != self.claimant() {
            return Err(ColdSignError::ClaimToAnotherAccount);
        }
        let spend_schnorr_pk = crate::wallet_keys::stealth_view_key(master_seed)
            .meta_address()
            .spend_schnorr_pk;
        self.check_spend_schnorr_pk(&spend_schnorr_pk)
    }

    /// The offline device's check: the payments go into this wallet's own Account
    /// ([`ColdSignError::ClaimToAnotherAccount`]), and each one-time address is this wallet's,
    /// made from its own spend key and the witness given ([`ColdSignError::NotYourPayment`]).
    pub fn check(&self, master_seed: &[u8; 32]) -> Result<(), ColdSignError> {
        self.check_for_account(
            crate::wallet_keys::account_keypair(master_seed).address(),
            master_seed,
        )
    }

    fn check_spend_schnorr_pk(&self, spend_schnorr_pk: &[u8; 32]) -> Result<(), ColdSignError> {
        if self.claims().iter().all(|c| {
            stealth_v3_one_time_address(spend_schnorr_pk, &c.stealth_tweak)
                == Some(c.one_time_address)
        }) {
            Ok(())
        } else {
            Err(ColdSignError::NotYourPayment)
        }
    }

    /// Checks the request against canonical `expected_account` ([`Self::check_for_account`]) and
    /// signs each claim, for the network `chain`, with the wallet's stealth spend key (zero
    /// network I/O).
    pub fn sign_offline_for_account(
        &self,
        chain: &ChainDomain,
        expected_account: Address,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdClaims, ColdSignError> {
        self.check_for_account(expected_account, master_seed)?;
        let stealth = crate::wallet_keys::stealth_keypair(master_seed);
        let claimant = self.claimant();
        let signatures = self
            .claims()
            .iter()
            .map(|c| {
                stealth
                    .sign_claim(chain, &c.one_time_address, &claimant, &c.stealth_tweak)
                    .to_bytes()
            })
            .collect();
        SignedColdClaims::new(self.id(), signatures)
    }

    /// Checks the request ([`Self::check`]) and signs each claim, for the network `chain`, with
    /// the wallet's stealth spend key (zero network I/O).
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<SignedColdClaims, ColdSignError> {
        self.sign_offline_for_account(
            chain,
            crate::wallet_keys::account_keypair(master_seed).address(),
            master_seed,
        )
    }
}

/// One claim, signed and checked: ready to send to a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedColdClaim {
    pub claim: ColdClaim,
    /// The hybrid claim signature by the wallet's stealth spend key.
    pub signature: Vec<u8>,
}

/// Where collecting a claim reply stands after one more scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdClaimReplyProgress {
    /// Still collecting: `have` of `count` parts so far.
    Partial { have: usize, count: usize },
    /// The whole reply, every signature checked.
    Complete(Vec<VerifiedColdClaim>),
}

/// The online device's side: collects the QR parts of the reply to **one** claim request and
/// checks every signature as a node would.
#[derive(Clone, Debug)]
pub struct ColdClaimReplyCollector {
    chain: ChainDomain,
    request: ColdClaimRequest,
    expected_head: String,
    parts: PartCollector,
}

impl ColdClaimReplyCollector {
    /// Starts collecting the reply to `request`, whose payments belong to `spend_schnorr_pk`
    /// (`StealthViewKey::meta_address().spend_schnorr_pk`) on the network `chain`.
    /// Refuses a request with a payment that key can't claim.
    pub fn new(
        chain: ChainDomain,
        request: ColdClaimRequest,
        spend_schnorr_pk: [u8; 32],
    ) -> Result<Self, ColdSignError> {
        request.check_spend_schnorr_pk(&spend_schnorr_pk)?;
        let mut expected_head = format!(
            "{}{}",
            SignedColdClaims::PREFIX,
            b64url_encode(request.id().as_bytes())
        );
        expected_head.truncate(SignedColdClaims::PREFIX.len() + 42);
        Ok(Self {
            chain,
            request,
            expected_head,
            parts: PartCollector::new(),
        })
    }

    /// Parts collected so far and how many the reply has.
    pub fn progress(&self) -> (usize, usize) {
        self.parts.progress()
    }

    /// Adds one scanned QR code, or pasted text holding several parts or the whole reply. On
    /// any error the parts collected so far are dropped.
    pub fn add(&mut self, scanned: &str) -> Result<ColdClaimReplyProgress, ColdSignError> {
        let result = self.add_inner(scanned);
        if result.is_err() {
            self.parts.reset();
        }
        result
    }

    fn add_inner(&mut self, scanned: &str) -> Result<ColdClaimReplyProgress, ColdSignError> {
        for part in scanned.split_whitespace().filter_map(parse_part) {
            if part.index == 1 {
                self.check_head(&part.text)?;
            }
        }
        match self.parts.add(scanned) {
            PartProgress::Partial { have, count } => {
                Ok(ColdClaimReplyProgress::Partial { have, count })
            }
            PartProgress::Whole(code) | PartProgress::Complete(code) => {
                let signed = SignedColdClaims::from_uri(&code)?;
                self.verify(&signed).map(ColdClaimReplyProgress::Complete)
            }
        }
    }

    fn check_head(&self, start: &str) -> Result<(), ColdSignError> {
        let n = start.len().min(self.expected_head.len());
        if start.as_bytes()[..n] == self.expected_head.as_bytes()[..n] {
            Ok(())
        } else if start.starts_with(SignedColdClaims::PREFIX) {
            Err(ColdSignError::DifferentClaimRequest)
        } else {
            Err(ColdSignError::NotAReply)
        }
    }

    /// Checks a whole reply against the request: it names this request, holds one signature
    /// per payment, and each signature is a valid claim of that payment into the request's
    /// Account by the wallet's spend key.
    pub fn verify(
        &self,
        signed: &SignedColdClaims,
    ) -> Result<Vec<VerifiedColdClaim>, ColdSignError> {
        if signed.request_id() != self.request.id()
            || signed.signatures().len() != self.request.claims().len()
        {
            return Err(ColdSignError::DifferentClaimRequest);
        }
        let claimant = self.request.claimant();
        self.request
            .claims()
            .iter()
            .zip(signed.signatures())
            .map(|(claim, signature)| {
                let parsed =
                    StealthClaim::from_bytes(signature).ok_or(ColdSignError::InvalidSignature)?;
                if verify_stealth_claim(&self.chain, &claim.one_time_address, &claimant, &parsed) {
                    Ok(VerifiedColdClaim {
                        claim: *claim,
                        signature: signature.clone(),
                    })
                } else {
                    Err(ColdSignError::InvalidSignature)
                }
            })
            .collect()
    }
}
