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

//! Proof that a wallet controls an address (`xcrown1_…`), for exchanges that must check a
//! self-hosted wallet before sending to it (the travel rule; see `docs/FINANCIAL_REGULATION.md`).
//!
//! The exchange picks a challenge (its name and a fresh nonce, say). The wallet signs
//! `XCR.ADDRESS_OWNERSHIP.V2 (network, genesis, address, challenge)` with its hybrid
//! Schnorr + ML-DSA-65 account key and embeds the key bundle, so the proof checks from the
//! address alone, offline, with no node. The domain tag keeps a proof from ever being valid
//! as a transaction or any other signature, and the network and genesis keep a practice
//! network proof from being valid on mainnet.
//!
//! A proof shows control of the key at signing time and nothing else: no balance, no history.

//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: `xcrown1_` signing, digest binding (`XCR.ADDRESS_OWNERSHIP.V2`), and
//!   verification delegate directly to `xcr-protocol` (`xcr_crypto::custody_codecs`).

use xcr_crypto::Keypair;
use xcr_crypto::custody_codecs::{
    self as proto, MAX_OWNERSHIP_CHALLENGE_BYTES, OwnershipCodecError,
};
use xcr_primitives::{Address, ChainDomain};

pub use xcr_crypto::custody_codecs::{OWNERSHIP_PROOF_PREFIX, OWNERSHIP_TAG};

/// Longest challenge accepted, in bytes.
pub const MAX_CHALLENGE_BYTES: usize = MAX_OWNERSHIP_CHALLENGE_BYTES;

/// Why a proof couldn't be made or didn't check out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnershipError {
    EmptyChallenge,
    ChallengeTooLong,
    /// Only hybrid (quantum-safe) accounts can make self-contained proofs.
    NotHybridAccount,
    Malformed,
    /// The proof was made for a different challenge.
    WrongChallenge,
    /// The signature doesn't match the address in the proof.
    BadSignature,
}

impl From<OwnershipCodecError> for OwnershipError {
    fn from(e: OwnershipCodecError) -> Self {
        match e {
            OwnershipCodecError::EmptyChallenge => Self::EmptyChallenge,
            OwnershipCodecError::ChallengeTooLong => Self::ChallengeTooLong,
            OwnershipCodecError::UnsupportedScheme => Self::NotHybridAccount,
            OwnershipCodecError::Malformed => Self::Malformed,
            OwnershipCodecError::WrongChallenge => Self::WrongChallenge,
            OwnershipCodecError::BadSignature => Self::BadSignature,
        }
    }
}

impl std::fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EmptyChallenge => "Enter the challenge text the exchange gave you.",
            Self::ChallengeTooLong => "That challenge is too long (512 bytes at most).",
            Self::NotHybridAccount => "This account can't sign ownership proofs.",
            Self::Malformed => "That isn't an xcrown1_ ownership proof, or it's incomplete.",
            Self::WrongChallenge => "This proof was made for a different challenge.",
            Self::BadSignature => "The proof's signature doesn't match its address.",
        })
    }
}

impl std::error::Error for OwnershipError {}

/// Signs an ownership proof for `kp`'s address (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, or
/// NIST Level-5 `SLH-DSA-256s` `0x07`).
pub fn prove_ownership(
    chain: &ChainDomain,
    kp: &mut Keypair,
    challenge: &str,
) -> Result<String, OwnershipError> {
    proto::prove_ownership(chain, kp, challenge).map_err(OwnershipError::from)
}

/// Signs an ownership proof for the wallet's account address.
pub fn prove_account_ownership(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    challenge: &str,
) -> Result<String, OwnershipError> {
    prove_ownership(
        chain,
        &mut crate::wallet_keys::account_keypair(master_seed),
        challenge,
    )
}

/// What a valid proof shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnership {
    pub address: Address,
    pub challenge: String,
}

/// Checks a proof's signature and returns the address and challenge it was made for. Use
/// [`verify_ownership`] when you issued the challenge yourself.
pub fn read_ownership_proof(
    chain: &ChainDomain,
    proof: &str,
) -> Result<VerifiedOwnership, OwnershipError> {
    proto::read_ownership_proof(chain, proof)
        .map(|v| VerifiedOwnership {
            address: v.address,
            challenge: v.challenge,
        })
        .map_err(OwnershipError::from)
}

/// Checks a proof against the challenge you issued and returns the address it proves.
pub fn verify_ownership(
    chain: &ChainDomain,
    proof: &str,
    challenge: &str,
) -> Result<Address, OwnershipError> {
    proto::verify_ownership(chain, proof, challenge).map_err(OwnershipError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{hex_decode, hex_encode};
    use crate::wallet_keys::{account_keypair, legacy_account_keypair};

    const SEED: [u8; 32] = [9u8; 32];

    #[test]
    fn a_proof_verifies_against_its_challenge_and_names_the_account() {
        let proof =
            prove_account_ownership(&crate::TEST_CHAIN, &SEED, "ExampleX withdrawal 7f3a").unwrap();
        assert!(proof.starts_with(OWNERSHIP_PROOF_PREFIX));
        assert_eq!(
            verify_ownership(&crate::TEST_CHAIN, &proof, "ExampleX withdrawal 7f3a"),
            Ok(account_keypair(&SEED).address())
        );
        // Copy-and-paste whitespace on either side doesn't matter.
        assert_eq!(
            verify_ownership(
                &crate::TEST_CHAIN,
                &format!("  {proof}\n"),
                " ExampleX withdrawal 7f3a\n"
            ),
            Ok(account_keypair(&SEED).address())
        );
    }

    #[test]
    fn a_proof_for_another_challenge_is_refused() {
        let proof = prove_account_ownership(&crate::TEST_CHAIN, &SEED, "nonce 1").unwrap();
        assert_eq!(
            verify_ownership(&crate::TEST_CHAIN, &proof, "nonce 2"),
            Err(OwnershipError::WrongChallenge)
        );
    }

    #[test]
    fn tampering_is_caught() {
        let proof = prove_account_ownership(&crate::TEST_CHAIN, &SEED, "nonce 1").unwrap();
        let hex = proof.strip_prefix(OWNERSHIP_PROOF_PREFIX).unwrap();
        let mut raw = hex_decode(hex).unwrap();

        // Claim someone else's address.
        let mut other = raw.clone();
        other[1..33].copy_from_slice(account_keypair(&[1u8; 32]).address().as_bytes());
        let forged = format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&other));
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &forged),
            Err(OwnershipError::BadSignature)
        );

        // Rewrite the challenge (same length) without re-signing.
        raw[35] ^= 1;
        let forged = format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&raw));
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &forged),
            Err(OwnershipError::BadSignature)
        );

        // Truncated or not a proof at all.
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, &proof[..proof.len() / 2]),
            Err(OwnershipError::Malformed)
        );
        assert_eq!(
            read_ownership_proof(&crate::TEST_CHAIN, "address:abcdef012345"),
            Err(OwnershipError::Malformed)
        );
    }

    #[test]
    fn challenges_must_be_present_and_short() {
        assert_eq!(
            prove_account_ownership(&crate::TEST_CHAIN, &SEED, "  \n"),
            Err(OwnershipError::EmptyChallenge)
        );
        assert_eq!(
            prove_account_ownership(
                &crate::TEST_CHAIN,
                &SEED,
                &"a".repeat(MAX_CHALLENGE_BYTES + 1)
            ),
            Err(OwnershipError::ChallengeTooLong)
        );
    }

    #[test]
    fn legacy_schnorr_accounts_cannot_prove() {
        assert_eq!(
            prove_ownership(
                &crate::TEST_CHAIN,
                &mut legacy_account_keypair(&SEED),
                "nonce"
            ),
            Err(OwnershipError::NotHybridAccount)
        );
    }
}
