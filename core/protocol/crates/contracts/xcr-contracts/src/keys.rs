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

//! The account key every contract authorization is signed with: how it derives from a wallet
//! seed, how it signs, and how anyone checks the signature.

use alloc::vec::Vec;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme, domain_hash};
use xcr_primitives::{Address, Hash32};

/// Domain tag for the public account (spending and signing) key.
pub const ACCOUNT_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// The account key's 32-byte secret seed.
pub fn account_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(ACCOUNT_KEY_TAG, &[master_seed]).0
}

/// Signature scheme of every wallet account: hybrid Schnorr25519 + ML-DSA-65, both required
/// (`docs/QUANTUM_READINESS.md` D1, D2). Mainnet refuses to register accounts of any other scheme.
pub const ACCOUNT_SCHEME: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;

/// The wallet's account keypair: its public address and the key that signs its transactions.
pub fn account_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(ACCOUNT_SCHEME, account_secret(master_seed))
}

/// The Schnorr-only account keypair that wallets used before hybrid accounts. Same seed, different
/// address: kept only so funds still held at old testnet addresses can be swept to the new one.
pub fn legacy_account_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        SignatureScheme::AccountSchnorr25519,
        account_secret(master_seed),
    )
}

/// Signs `message` so that anyone can check it from the signer's 33-byte public key alone, with
/// no chain state: hybrid Schnorr + ML-DSA-65 keys embed their key bundle (5,359 bytes), other
/// keys produce their normal signature. Used for contract authorizations and for offline
/// instruments (checks, swap offers, vouchers) that are verified before or without the chain.
pub fn sign_self_contained(kp: &mut Keypair, message: &[u8]) -> Vec<u8> {
    kp.sign_publishing_key_bundle(message)
        .unwrap_or_else(|| kp.sign(message))
        .to_bytes()
}

/// Checks a [`sign_self_contained`] signature `signature_bytes` over `digest`: `pubkey` must hash to
/// `owner` and verify the signature.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_address_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_address_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_address_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        owner,
        digest,
        signature_bytes,
    )
}

/// [`verify_address_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `owner` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_address_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, owner, pubkey, digest, signature_bytes)
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `ACCOUNT_KEY_TAG` (docs/NAMING_MIGRATION.md)"
)]
pub const POCKET_KEY_TAG: &str = ACCOUNT_KEY_TAG;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `account_secret` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn pocket_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    account_secret(master_seed)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `account_keypair` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    account_keypair(master_seed)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `legacy_account_keypair` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn legacy_pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    legacy_account_keypair(master_seed)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `verify_address_sig` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn verify_pocket_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_address_sig(pubkey, owner, digest, signature_bytes)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.7",
    note = "renamed to `verify_address_sig_in` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn verify_pocket_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_address_sig_in(keys, pubkey, owner, digest, signature_bytes)
}
// xcr-rename: keep-end
