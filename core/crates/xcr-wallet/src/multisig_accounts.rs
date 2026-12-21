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

//! Multisig accounts: creating a policy, signing a share and combining shares.

use crate::wallet_file::WalletFile;
use std::io;

use xcr_contracts::keys::MULTISIG_SHARE_PREFIX;
use xcr_sdk::{
    ColdReview, LocalHandleBook, MultisigShare, multisig_combine_cold_transfer,
    multisig_sign_cold_request_with_keypair,
    multisig_sign_cold_request_with_keypair_allow_unchecked, policy_from_uri, policy_to_uri,
};

use crate::cold_signing::{account_key_hex, parse_watch_pubkey_hex, read_cold_request};
use crate::helpers::{csv_items, invalid_input};
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed_with_role_zeroizing};

/// Builds a k-of-n multisig account from members' 66-hex hybrid account keys (from
/// `export-pubkey`). Returns the `xcrmsig1_` policy, the account's 66-hex watch-only key and
/// its address.
pub fn cli_multisig_create(
    threshold: u8,
    members_csv: &str,
) -> io::Result<(String, String, xcr_primitives::Address)> {
    let members = csv_items(members_csv)
        .map(|hex| {
            parse_watch_pubkey_hex(hex)
                .ok_or_else(|| invalid_input(format!("invalid 66-hex member key `{hex}`")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = xcr_crypto::MultisigPolicy::new(threshold, members).ok_or_else(|| {
        invalid_input(format!(
            "need 1 <= threshold <= members <= {} distinct hybrid member keys",
            xcr_crypto::MAX_MULTISIG_MEMBERS
        ))
    })?;
    let account = policy.account_public_key();
    Ok((
        policy_to_uri(&policy),
        account_key_hex(&account),
        account.to_address(),
    ))
}

/// Checks and signs a cold request (`xcrunsigned2_`, whole or as QR parts) from a multisig
/// account as one member, the wallet with `seed`. Returns the review for the member's screen and
/// the `xcrmsigshare1_` share (`MULTISIG_SHARE_PREFIX`).
///
/// Refuses legacy unchecked `xcrunsigned1_` requests by default (`16 H-03`); use
/// [`cli_multisig_sign_with_seed_allow_unchecked`] only with explicit user override.
pub fn cli_multisig_sign_with_seed(
    seed: &[u8; 32],
    policy_uri: &str,
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<(ColdReview, String)> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(request_text)?;
    let (_, mut active_kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    multisig_sign_cold_request_with_keypair(
        &crate::cli_chain(),
        &policy,
        seed,
        &mut active_kp,
        &request,
        contacts,
    )
    .map(|(review, share)| (review, share.to_uri()))
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// Explicit opt-in variant of [`cli_multisig_sign_with_seed`] permitting legacy unchecked
/// `xcrunsigned1_` requests (`16 H-03`).
pub fn cli_multisig_sign_with_seed_allow_unchecked(
    seed: &[u8; 32],
    policy_uri: &str,
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<(ColdReview, String)> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(request_text)?;
    let (_, mut active_kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    multisig_sign_cold_request_with_keypair_allow_unchecked(
        &crate::cli_chain(),
        &policy,
        seed,
        &mut active_kp,
        &request,
        contacts,
    )
    .map(|(review, share)| (review, share.to_uri()))
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// [`cli_multisig_sign_with_seed`] for the wallet at `wallet_path`, with its saved contacts and
/// role-scoped `.accountbinding` (`HI-31`, isolated from real contacts during decoy sessions).
pub fn cli_multisig_review_and_sign(
    wallet_path: &WalletFile,
    policy_uri: &str,
    request_text: &str,
) -> io::Result<(ColdReview, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let contacts = (!role.is_decoy())
        .then(|| LocalHandleBook::load(&cli_sidecar_path(wallet_path, "aliases")));
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(request_text)?;
    let (_, mut active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    multisig_sign_cold_request_with_keypair(
        &crate::cli_chain(),
        &policy,
        seed.as_bytes(),
        &mut active_kp,
        &request,
        contacts.as_ref(),
    )
    .map(|(review, share)| (review, share.to_uri()))
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// Explicit opt-in variant of [`cli_multisig_review_and_sign`] permitting legacy unchecked
/// `xcrunsigned1_` requests (`16 H-03`).
pub fn cli_multisig_review_and_sign_allow_unchecked(
    wallet_path: &WalletFile,
    policy_uri: &str,
    request_text: &str,
) -> io::Result<(ColdReview, String)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let contacts = (!role.is_decoy())
        .then(|| LocalHandleBook::load(&cli_sidecar_path(wallet_path, "aliases")));
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(request_text)?;
    let (_, mut active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    multisig_sign_cold_request_with_keypair_allow_unchecked(
        &crate::cli_chain(),
        &policy,
        seed.as_bytes(),
        &mut active_kp,
        &request,
        contacts.as_ref(),
    )
    .map(|(review, share)| (review, share.to_uri()))
    .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// Signs a cold request from a multisig account as one member (this wallet) and returns the
/// `xcrmsigshare1_` share ([`cli_multisig_review_and_sign`] also returns the review).
pub fn cli_multisig_sign(
    wallet_path: &WalletFile,
    policy_uri: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    cli_multisig_review_and_sign(wallet_path, policy_uri, unsigned_uri).map(|(_, share)| share)
}

/// Explicit opt-in variant of [`cli_multisig_sign`] permitting legacy `xcrunsigned1_` (`16 H-03`).
pub fn cli_multisig_sign_allow_unchecked(
    wallet_path: &WalletFile,
    policy_uri: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    cli_multisig_review_and_sign_allow_unchecked(wallet_path, policy_uri, unsigned_uri)
        .map(|(_, share)| share)
}

/// Combines members' `xcrmsigshare1_` (or legacy `xcrshare1_`) signatures into the `xcrsigned2_`
/// reply to a cold request (`xcrunsigned2_` or `xcrunsigned1_`, whole or as QR parts).
pub fn cli_multisig_combine(
    policy_uri: &str,
    shares_csv: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(unsigned_uri)?;
    let unsigned = request
        .transfer()
        .ok_or_else(|| invalid_input("not a cold transfer request"))?;
    let shares = csv_items(shares_csv)
        .map(|uri| {
            MultisigShare::from_uri(uri).ok_or_else(|| {
                invalid_input(format!(
                    "invalid {MULTISIG_SHARE_PREFIX} multisig signature share"
                ))
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    multisig_combine_cold_transfer(&crate::cli_chain(), &policy, unsigned, &shares)
        .map(|signed| signed.to_uri())
        .map_err(invalid_input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;
    use xcr_primitives::Amount;
    use xcr_sdk::{ColdTransferRequest, RotatedAccountBinding};

    #[test]
    fn hi31_wallet_multisig_cold_sign_resolves_rotated_slh_dsa_256s_member_key() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_hi31_msig_slh_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let member1 = WalletFile::new(dir.join("m1.wallet"));
        let member2 = WalletFile::new(dir.join("m2.wallet"));
        crate::save_wallet_seed(&member1, &[0xD1; 32]).unwrap();
        crate::save_wallet_seed(&member2, &[0xD2; 32]).unwrap();
        let m1_seed = crate::wallet_file::cli_keys_seed(&[0xD1; 32]);
        let m1_genesis = xcr_sdk::account_keypair(&m1_seed).address();

        // Member 1 rotates to SLH-DSA-256s (`0x07`).
        crate::key_change::save_rotated_account_binding(
            member1.path(),
            &RotatedAccountBinding {
                account_address: m1_genesis,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 1,
            },
        )
        .unwrap();

        let (_, m1_pk_hex) = crate::cold_signing::cli_export_watch_pubkey_hex(&member1).unwrap();
        let (_, m2_pk_hex) = crate::cold_signing::cli_export_watch_pubkey_hex(&member2).unwrap();
        let (policy_uri, _acct_hex, msig_addr) =
            cli_multisig_create(2, &format!("{m1_pk_hex},{m2_pk_hex}")).unwrap();

        let recipient = xcr_sdk::stealth_keypair(&[0xD9; 32]).meta_address();
        let (req, _) = ColdTransferRequest::prepare(
            msig_addr,
            0,
            recipient,
            Amount::from_credits(10).unwrap(),
            Amount::from_bits(1_000),
            "msig-slh",
            [0x55; 32],
        )
        .unwrap();
        let req_uri = req.to_uri();

        let (review1, share1) = cli_multisig_review_and_sign(&member1, &policy_uri, &req_uri)
            .expect("rotated SLH-DSA-256s member wallet must sign multisig cold request");
        assert!(review1.recipient_checked());
        let (_review2, share2) =
            cli_multisig_review_and_sign(&member2, &policy_uri, &req_uri).unwrap();
        let combined =
            cli_multisig_combine(&policy_uri, &format!("{share1},{share2}"), &req_uri).unwrap();
        assert!(combined.starts_with(xcr_sdk::SignedColdTransfer::PREFIX));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
