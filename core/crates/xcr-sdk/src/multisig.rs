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

//! **k-of-n multisig wallets** over the air-gapped cold-transfer flow (`docs/QUANTUM_READINESS.md`
//! item 10). Replaces FROST, which split one Schnorr key and was not quantum-safe.
//!
//! 1. The members exchange their hybrid account public keys and build a [`MultisigPolicy`]
//!    (`xcrmsig1_`). Its account key and address follow from the policy alone.
//! 2. The online watch-only wallet prepares an `xcrunsigned2_` transfer from that address
//!    ([`crate::cold_sign::ColdTransferRequest`]).
//! 3. Each member checks who it pays and signs it on their own device with
//!    [`multisig_sign_cold_request`] (or [`multisig_sign_cold_transfer`] for the bare transfer),
//!    producing a share (`xcrmsigshare1_`), a full agile PQ signature of about 5.4 KB (distinct
//!    from `xcrshare1_` Shamir guardian shares, `16 H-13`).
//! 4. Anyone holding `k` shares runs [`multisig_combine_cold_transfer`] to get the
//!    `xcrsigned2_` reply, which the watch-only wallet attaches as usual (as QR parts if it
//!    crosses an air gap: 19 for a 2-of-3 account, see [`crate::cold_sign`]).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: [`MultisigShare`] and [`MULTISIG_SHARE_PREFIX`] (`"xcrmsigshare1_"`)
//!   delegate directly to `xcr-protocol` (`xcr_contracts::keys`).
//!
//! No member ever holds the others' secrets, and there is no dealer. Every member signature is a
//! full agile PQ signature; a Schnorr-only key can't be a member, sign a share or be read from one.

use xcr_crypto::{Keypair, MultisigPolicy, Signature};
use xcr_primitives::ChainDomain;

pub use xcr_contracts::keys::{MULTISIG_SHARE_PREFIX, MultisigShare};

use crate::cold_sign::{
    ColdReview, ColdSignError, ColdSignRequest, SignedColdTransfer, UnsignedColdTransfer,
};
use crate::handles::LocalHandleBook;
use crate::hex::{hex_decode, hex_encode};

/// Prefix of a shared multisig policy.
pub const POLICY_PREFIX: &str = xcr_crypto::MULTISIG_POLICY_PREFIX;

/// `xcrmsig1_<hex policy bytes>`.
pub fn policy_to_uri(policy: &MultisigPolicy) -> String {
    format!("{POLICY_PREFIX}{}", hex_encode(&policy.to_bytes()))
}

/// Parses an `xcrmsig1_` policy (canonical encoding only).
pub fn policy_from_uri(uri: &str) -> Option<MultisigPolicy> {
    let raw = hex_decode(uri.trim().strip_prefix(POLICY_PREFIX)?)?;
    let (policy, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
    (used == raw.len()).then_some(policy)
}

/// Signs `unsigned`, for the network `chain`, as one member of `policy`, using that member's
/// active keypair `member_kp` (supporting rotated `SLH-DSA-256s` `0x07`, `HybridMlDsa87`,
/// `SlhDsa`, and Genesis `Hybrid65` members).
pub fn multisig_sign_cold_transfer_with_keypair(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_kp: &mut Keypair,
    unsigned: &UnsignedColdTransfer,
) -> Result<MultisigShare, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let tx_id = unsigned.signing_digest(chain);
    let (member_index, signature) = policy
        .sign_share(member_kp, tx_id.as_bytes())
        .ok_or("this wallet is not a member of the multisig policy")?;
    Ok(MultisigShare {
        tx_id,
        member_index,
        signature,
    })
}

/// Signs `unsigned`, for the network `chain`, as one member of `policy`, using that member's wallet master seed.
pub fn multisig_sign_cold_transfer(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    unsigned: &UnsignedColdTransfer,
) -> Result<MultisigShare, &'static str> {
    let mut kp = crate::wallet_keys::account_keypair(member_master_seed);
    multisig_sign_cold_transfer_with_keypair(chain, policy, &mut kp, unsigned)
}

/// Checks a cold request the way a single-key cold wallet does ([`ColdSignRequest::review`]:
/// an `xcrunsigned2_` request must pay the recipient it names) and signs its transfer as one
/// member of `policy` using that member's active keypair `member_kp` (supporting rotated
/// `SLH-DSA-256s` members).
pub fn multisig_sign_cold_request_with_keypair(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    member_kp: &mut Keypair,
    request: &ColdSignRequest,
    contacts: Option<&LocalHandleBook>,
) -> Result<(ColdReview, MultisigShare), &'static str> {
    if matches!(request, ColdSignRequest::UncheckedTransfer(_)) {
        return Err(ColdSignError::RecipientMismatch.message());
    }
    multisig_sign_cold_request_with_keypair_allow_unchecked(
        chain,
        policy,
        member_master_seed,
        member_kp,
        request,
        contacts,
    )
}

/// Explicit opt-in variant of [`multisig_sign_cold_request_with_keypair`] that also allows signing
/// legacy unchecked `xcrunsigned1_` transfer requests after explicit user confirmation (`16 H-03`).
pub fn multisig_sign_cold_request_with_keypair_allow_unchecked(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    member_kp: &mut Keypair,
    request: &ColdSignRequest,
    contacts: Option<&LocalHandleBook>,
) -> Result<(ColdReview, MultisigShare), &'static str> {
    let unsigned = request
        .transfer()
        .ok_or("a claim request is signed by the wallet that received the payments, not by a multisig member")?;
    let review = request
        .review(member_master_seed, contacts)
        .map_err(ColdSignError::message)?;
    let share = multisig_sign_cold_transfer_with_keypair(chain, policy, member_kp, unsigned)?;
    Ok((review, share))
}

/// Checks a cold request the way a single-key cold wallet does ([`ColdSignRequest::review`]:
/// an `xcrunsigned2_` request must pay the recipient it names) and signs its transfer as one
/// member of `policy`. Returns the review for the member's screen with the share.
///
/// Legacy unchecked `xcrunsigned1_` requests are **refused by default** to prevent accidental
/// blind signing (`16 H-03`). Call [`multisig_sign_cold_request_allow_unchecked`] only after
/// explicit user confirmation.
pub fn multisig_sign_cold_request(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    request: &ColdSignRequest,
    contacts: Option<&LocalHandleBook>,
) -> Result<(ColdReview, MultisigShare), &'static str> {
    let mut kp = crate::wallet_keys::account_keypair(member_master_seed);
    multisig_sign_cold_request_with_keypair(
        chain,
        policy,
        member_master_seed,
        &mut kp,
        request,
        contacts,
    )
}

/// Explicit opt-in variant of [`multisig_sign_cold_request`] that also allows signing legacy
/// unchecked `xcrunsigned1_` transfer requests after explicit user confirmation (`16 H-03`).
pub fn multisig_sign_cold_request_allow_unchecked(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    request: &ColdSignRequest,
    contacts: Option<&LocalHandleBook>,
) -> Result<(ColdReview, MultisigShare), &'static str> {
    let mut kp = crate::wallet_keys::account_keypair(member_master_seed);
    multisig_sign_cold_request_with_keypair_allow_unchecked(
        chain,
        policy,
        member_master_seed,
        &mut kp,
        request,
        contacts,
    )
}

/// Combines at least `threshold` members' shares into the `xcrsigned2_` reply for `unsigned`.
/// Shares for other transfers, from non-members, invalid or duplicated, are ignored.
pub fn multisig_combine_cold_transfer(
    chain: &ChainDomain,
    policy: &MultisigPolicy,
    unsigned: &UnsignedColdTransfer,
    shares: &[MultisigShare],
) -> Result<SignedColdTransfer, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let tx_id = unsigned.signing_digest(chain);
    let usable: Vec<(u8, Signature)> = shares
        .iter()
        .filter(|s| s.tx_id == tx_id)
        .map(|s| (s.member_index, s.signature.clone()))
        .collect();
    let combined = policy
        .combine(&usable, tx_id.as_bytes())
        .ok_or("not enough valid member signatures for the threshold")?;
    SignedColdTransfer::new(tx_id, combined)
        .map_err(|_| "the combined signature is not a multisig of hybrid signatures")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold_sign::{ColdReplyCollector, ColdReplyProgress};
    use crate::wallet_keys::account_keypair;
    use xcr_primitives::{Address, Amount};

    fn unsigned_from(from: Address) -> UnsignedColdTransfer {
        UnsignedColdTransfer {
            from,
            to_stealth: Address::from_bytes([0x55; 32]),
            stealth_view_tag: 0x2A,
            amount: Amount::from_chips(1_250).unwrap(),
            fee: Amount::from_bits(500),
            nonce: 1,
            value_commitment: [0x33; 32],
        }
    }

    #[test]
    fn two_of_three_cold_transfer_round_trips_through_uris() {
        let seeds = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
        let members = seeds
            .iter()
            .map(|s| account_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let policy = policy_from_uri(&policy_to_uri(&policy)).unwrap();
        let account = policy.account_public_key();
        let unsigned = unsigned_from(account.to_address());

        let share_a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let share_c =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[2], &unsigned).unwrap();
        let share_a = MultisigShare::from_uri(&share_a.to_uri()).unwrap();
        let share_c = MultisigShare::from_uri(&share_c.to_uri()).unwrap();

        // One share is not enough.
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                std::slice::from_ref(&share_a)
            )
            .is_err()
        );
        // The same member twice is not enough either.
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                &[share_a.clone(), share_a.clone()]
            )
            .is_err()
        );

        let signed = multisig_combine_cold_transfer(
            &crate::TEST_CHAIN,
            &policy,
            &unsigned,
            &[share_c, share_a],
        )
        .unwrap();
        let signed = SignedColdTransfer::from_uri(&signed.to_uri()).unwrap();
        let tx = unsigned
            .attach_verified_signature(&crate::TEST_CHAIN, &signed, &account)
            .expect("the combined signature verifies against the multisig account");
        assert_eq!(tx.id, unsigned.signing_digest(&crate::TEST_CHAIN));

        // Across an air gap the reply travels as QR parts, read in any order.
        let parts = signed.to_qr_parts();
        assert_eq!(parts.len(), 19);
        assert!(
            signed
                .to_qr_codes()
                .unwrap()
                .iter()
                .all(|c| c.version() <= 20)
        );
        let mut collector =
            ColdReplyCollector::new(crate::TEST_CHAIN, unsigned.clone(), account).unwrap();
        let mut scanned = None;
        for part in parts.iter().rev().chain(parts.iter()) {
            if let ColdReplyProgress::Complete(t) = collector.add(part).unwrap() {
                scanned = Some(*t);
                break;
            }
        }
        assert_eq!(scanned, Some(tx.clone()));

        // A node checks it by the same rule as any account's spend, with no stored state.
        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
        assert_eq!(
            xcr_crypto::verify_account_spend(&account, tx.id.as_bytes(), &sig, None),
            Ok(None)
        );
        // A member's key is not the account's key.
        assert!(
            unsigned
                .attach_verified_signature(
                    &crate::TEST_CHAIN,
                    &signed,
                    &account_keypair(&seeds[0]).public_key()
                )
                .is_err()
        );
    }

    #[test]
    fn schnorr_only_keys_and_signatures_have_no_way_in() {
        use crate::cold_sign::ColdSignError;
        use crate::wallet_keys::legacy_account_keypair;

        let seeds = [[0xC1; 32], [0xC2; 32]];
        let hybrid: Vec<_> = seeds
            .iter()
            .map(|s| account_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, hybrid.clone()).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());
        let tx_id = unsigned.signing_digest(&crate::TEST_CHAIN);

        // A Schnorr-only key can't be a member of a policy.
        let mut classical = legacy_account_keypair(&seeds[1]);
        assert!(MultisigPolicy::new(2, vec![hybrid[0], classical.public_key()]).is_none());
        assert!(MultisigPolicy::new(1, vec![classical.public_key()]).is_none());

        // A Schnorr-only signature can't be read as a member's share (under either prefix)...
        let schnorr = classical.sign(tx_id.as_bytes());
        let mut raw = tx_id.as_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&schnorr.to_bytes());
        assert!(
            MultisigShare::from_uri(&format!("{MULTISIG_SHARE_PREFIX}{}", hex_encode(&raw)))
                .is_none()
        );
        assert!(MultisigShare::from_uri(&format!("xcrshare1_{}", hex_encode(&raw))).is_none());
        // ...and one handed straight to the combiner doesn't count towards the threshold.
        let a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let forged = MultisigShare {
            tx_id,
            member_index: 1 - a.member_index,
            signature: schnorr.clone(),
        };
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                &[a.clone(), forged]
            )
            .is_err()
        );

        // A multisig signature holding a Schnorr-only share can't be put in a reply.
        let lesser = Signature::Multisig {
            policy: policy.clone(),
            shares: vec![
                (a.member_index, a.signature.clone()),
                (1 - a.member_index, schnorr),
            ],
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, lesser),
            Err(ColdSignError::SignatureNotHybrid)
        );
        // Nor can one with no shares at all.
        let empty = Signature::Multisig {
            policy,
            shares: Vec::new(),
        };
        assert_eq!(
            SignedColdTransfer::new(tx_id, empty),
            Err(ColdSignError::SignatureNotHybrid)
        );
    }

    #[test]
    fn outsiders_and_other_transfers_are_refused() {
        let seeds = [[0xB1; 32], [0xB2; 32]];
        let members = seeds
            .iter()
            .map(|s| account_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());

        assert!(
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &[0xB9; 32], &unsigned)
                .is_err()
        );
        assert!(
            multisig_sign_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &seeds[0],
                &unsigned_from(Address::from_bytes([1; 32]))
            )
            .is_err()
        );

        // A share signed for a different transfer does not count.
        let mut other = unsigned.clone();
        other.nonce = 2;
        let a =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let b_other =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[1], &other).unwrap();
        assert!(
            multisig_combine_cold_transfer(&crate::TEST_CHAIN, &policy, &unsigned, &[a, b_other])
                .is_err()
        );
    }

    #[test]
    fn multisig_share_prefix_is_distinct_from_shamir_and_unchecked_v1_is_refused_by_default() {
        let seeds = [[0xD1; 32], [0xD2; 32]];
        let members = seeds
            .iter()
            .map(|s| account_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());

        let share =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[0], &unsigned).unwrap();
        let share_uri = share.to_uri();
        assert_eq!(MULTISIG_SHARE_PREFIX, "xcrmsigshare1_");
        assert!(share_uri.starts_with(MULTISIG_SHARE_PREFIX));
        assert!(!share_uri.starts_with(crate::shamir::SHAMIR_URI_PREFIX));
        // Shamir parser refuses multisig shares, and multisig parser refuses Shamir shares (`16 H-13`).
        assert!(crate::shamir::ShamirShare::from_uri(&share_uri).is_err());
        let shamir = crate::shamir::split_secret_shamir(&[0x44; 32], 2, 3, &[0x55; 32]).unwrap();
        assert!(MultisigShare::from_uri(&shamir[0].to_uri()).is_none());

        // Unchecked `xcrunsigned1_` cold request is refused by default (`16 H-03`), and only
        // succeeds via explicit opt-in `multisig_sign_cold_request_allow_unchecked`.
        let unchecked = ColdSignRequest::UncheckedTransfer(unsigned.clone());
        assert!(
            multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seeds[0], &unchecked, None)
                .is_err()
        );
        let (review, opt_in_share) = multisig_sign_cold_request_allow_unchecked(
            &crate::TEST_CHAIN,
            &policy,
            &seeds[0],
            &unchecked,
            None,
        )
        .unwrap();
        assert!(!review.recipient_checked());
        assert_eq!(opt_in_share.tx_id, share.tx_id);
        assert_eq!(opt_in_share.member_index, share.member_index);
        assert!(opt_in_share.to_uri().starts_with(MULTISIG_SHARE_PREFIX));
        let share_b =
            multisig_sign_cold_transfer(&crate::TEST_CHAIN, &policy, &seeds[1], &unsigned).unwrap();
        assert!(
            multisig_combine_cold_transfer(
                &crate::TEST_CHAIN,
                &policy,
                &unsigned,
                &[opt_in_share, share_b],
            )
            .is_ok()
        );
    }

    #[test]
    fn hi31_multisig_sign_with_rotated_slh_dsa_256s_member_keypair() {
        let seed_a = [0xE1; 32];
        let seed_b = [0xE2; 32];
        let mut kp_a = crate::wallet_keys::slh_dsa_256s_account_keypair(&seed_a);
        let kp_b = account_keypair(&seed_b);
        let policy = MultisigPolicy::new(2, vec![kp_a.public_key(), kp_b.public_key()]).unwrap();
        let account = policy.account_public_key();
        let recipient = crate::wallet_keys::stealth_keypair(&[0xE9; 32]).meta_address();
        let (req, _) = crate::cold_sign::ColdTransferRequest::prepare(
            account.to_address(),
            0,
            recipient,
            Amount::from_chips(500).unwrap(),
            Amount::from_bits(800),
            "multisig-slh",
            [0x33; 32],
        )
        .unwrap();
        let cold_req = ColdSignRequest::Transfer(Box::new(req.clone()));

        // Seed-only helper fails because seed_a's default Hybrid65 key is not in `policy`.
        assert!(
            multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seed_a, &cold_req, None)
                .is_err()
        );

        // Active rotated SLH-DSA-256s keypair signs the share cleanly.
        let (review, share_a) = multisig_sign_cold_request_with_keypair(
            &crate::TEST_CHAIN,
            &policy,
            &seed_a,
            &mut kp_a,
            &cold_req,
            None,
        )
        .expect("rotated SLH-DSA-256s member must sign multisig cold request");
        assert!(review.recipient_checked());
        let share_a_back = MultisigShare::from_uri(&share_a.to_uri()).unwrap();
        let (_, share_b) =
            multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seed_b, &cold_req, None)
                .unwrap();

        let signed = multisig_combine_cold_transfer(
            &crate::TEST_CHAIN,
            &policy,
            &req.transfer,
            &[share_a_back, share_b],
        )
        .expect("combining rotated SLH-DSA-256s + Hybrid65 shares must succeed");
        let tx = req
            .transfer
            .attach_verified_signature(&crate::TEST_CHAIN, &signed, &account)
            .expect("combined multisig tx with SLH-DSA-256s member must verify");
        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
        assert_eq!(
            xcr_crypto::verify_account_spend(&account, tx.id.as_bytes(), &sig, None),
            Ok(None)
        );
    }
}
