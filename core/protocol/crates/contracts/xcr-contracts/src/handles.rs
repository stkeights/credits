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

//! **On-chain `@name.xcr` handles.**
//!
//! Resolves human-readable `@alice.xcr` handles directly from Merkle-authenticated Layer-1 state
//! without relying on ICANN domain registrars, DNS servers, or TLS Certificate Authorities:
//! - Canonical names: `3..=24` chars (`a-z`, `0-9`, `_`, `-`), displayed as `@<name>.xcr`.
//! - Anti-squatting fee is **100% protocol-routed** (`85%` PoNC miners + `15%` permanent burn; `0%` company cut).
//! - Maps `@name.xcr` -> `(owner_account, owner_pubkey, stealth_meta_uri)` with `1-RTT` key rotation/transfer.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Normalizes `@alice.xcr`, `@alice`, or `alice.xcr` into canonical lowercase `alice`.
pub fn normalize_xcr_handle(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = s.strip_prefix('@') {
        s = stripped.to_owned();
    }
    if let Some(stripped) = s.strip_suffix(".xcr") {
        s = stripped.to_owned();
    }
    if !(3..=24).contains(&s.len()) || s.starts_with("address") || s.starts_with("node") {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(s)
}

/// Formats a normalized handle (`alice`) in canonical display form (`@alice.xcr`).
pub fn format_xcr_handle(normalized: &str) -> String {
    format!("@{normalized}.xcr")
}

/// Anti-squatting registration fee (`1.00 XCR` for scarce 3-4 char names; `0.10 XCR` for 5+ chars).
pub fn registration_fee_for_handle(normalized: &str) -> Amount {
    if normalized.len() <= 4 {
        Amount::from_credits(1).unwrap()
    } else {
        Amount::from_chips(10).unwrap()
    }
}

/// Epoch- and namespace-aware registration fee (`docs/SELF_REGULATION.md` §3.4 `SR-12`):
/// - When `launch_dutch_epochs == 0` (`LocalDevnet`), equals [`registration_fee_for_handle`].
/// - During the launch window (`epoch < launch_dutch_epochs`), scarce `3..=4`-char handles decay
///   linearly from `50.0 XCR` at `Epoch 0` to `1.0 XCR` at `launch_dutch_epochs` (`30 days`).
/// - Above `100,000` active handles, adds `+1x` base fee per `100,000` active handles (up to `17x`)
///   so century-scale namespace squatting stays expensive while human handles stay affordable.
pub fn registration_fee_for_handle_at_epoch(
    normalized: &str,
    epoch: u64,
    launch_dutch_epochs: u64,
    active_handle_count: usize,
) -> Amount {
    let base = registration_fee_for_handle(normalized);
    if launch_dutch_epochs == 0 {
        return base;
    }
    let density_mult = 1u128 + ((active_handle_count / 100_000).min(16) as u128);
    let mut bits = base.bits().saturating_mul(density_mult);
    if normalized.len() <= 4 && epoch < launch_dutch_epochs {
        let remaining = (launch_dutch_epochs - epoch) as u128;
        let dutch_extra = base.bits().saturating_mul(49).saturating_mul(remaining)
            / (launch_dutch_epochs as u128);
        bits = bits.saturating_add(dutch_extra);
    }
    Amount::from_bits(bits)
}

/// Validates and normalizes a hierarchical sub-handle `label.parent.xcr` (e.g. `pay.alice.xcr`,
/// `U-03`). `parent` must be a valid canonical handle (`3..=24` chars) and `label` must be
/// `1..=24` chars (`a-z`, `0-9`, `_`, `-`, with no leading or trailing `'-'`).
pub fn validate_sub_handle(parent: &str, label: &str) -> Option<String> {
    let norm_parent = normalize_xcr_handle(parent)?;
    let norm_label = label.trim().to_ascii_lowercase();
    if !(1..=24).contains(&norm_label.len())
        || norm_label.starts_with('-')
        || norm_label.ends_with('-')
        || !norm_label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(format!("{norm_label}.{norm_parent}.xcr"))
}

/// Blinded commitment for 2-phase commit-reveal handle registration (`U-03`), bound to `chain`.
pub fn handle_commitment(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.COMMITMENT.V1",
        chain,
        &[normalized_name.as_bytes(), owner.as_bytes(), salt],
    )
}

/// Phase-1 commit digest signed by `actor` in 2-phase handle registration (`U-03`).
pub fn handle_commit_digest(
    chain: &ChainDomain,
    commitment: &Hash32,
    actor: &Address,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.COMMIT.V1",
        chain,
        &[
            commitment.as_bytes(),
            actor.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub fn handle_register_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.REGISTER.V3",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub type SignedHandleRegistration = (String, Address, PublicKey, Amount, Hash32, Vec<u8>);

pub fn sign_handle_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    if stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds 200 bytes");
    }
    let fee = registration_fee_for_handle(&name);
    let mut kp = crate::keys::account_keypair(master_seed);
    let owner = kp.address();
    let tx_id = handle_register_digest(chain, &name, &owner, stealth_uri, fee, &[0u8; 16]);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), fee, tx_id, signature_bytes))
}

/// Signs a handle registration with an explicit `salt` (required when re-registering a previously
/// released handle).
pub fn sign_handle_register_with_salt(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
    salt: [u8; 16],
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    if stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds STEALTH_URI_MAX_LEN");
    }
    let fee = registration_fee_for_handle(&name);
    let mut kp = crate::keys::account_keypair(master_seed);
    let owner = kp.address();
    let tx_id = handle_register_digest(chain, &name, &owner, stealth_uri, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), fee, tx_id, signature_bytes))
}

pub fn handle_transfer_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    current_owner: &Address,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.TRANSFER.V2",
        chain,
        &[
            normalized_name.as_bytes(),
            current_owner.as_bytes(),
            new_owner.as_bytes(),
            new_stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_handle_transfer(
    chain: &ChainDomain,
    current_owner_seed: &[u8; 32],
    raw_handle: &str,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(String, Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    if new_stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds 200 bytes");
    }
    let mut kp = crate::keys::account_keypair(current_owner_seed);
    let owner = kp.address();
    let tx_id =
        handle_transfer_digest(chain, &name, &owner, new_owner, new_stealth_uri, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), tx_id, signature_bytes))
}

/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `owner` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_handle_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_handle_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_handle_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        owner,
        digest,
        signature_bytes,
    )
}

/// [`verify_handle_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `owner` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_handle_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, owner, pubkey, digest, signature_bytes)
}

/// Epochs without signed activity (`5 years` = `2,628,000` 1-minute epochs) after which the
/// handle of a wallet holding no XCR becomes due to be freed. A wallet with funds keeps its handle
/// indefinitely and never renews (`docs/LONG_TERM_SUSTAINABILITY.md` #9). The rule table holds
/// the value in force (`xcr_consensus::HandleExpiryRules`).
pub const DEFAULT_HANDLE_LEASE_EPOCHS: u64 = 2_628_000;

/// Grace period (`30 days` = `43,200` epochs) after [`DEFAULT_HANDLE_LEASE_EPOCHS`] before a due
/// handle is actually freed.
pub const DEFAULT_HANDLE_GRACE_EPOCHS: u64 = 43_200;

/// What the owner signs to release `@name.xcr` back to the open namespace. Also the request's id;
/// `salt` lets an owner who takes the handle again release it again later.
pub fn handle_release_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.RELEASE.V1",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// A signed release: `(normalized_name, owner, owner_pubkey, tx_id, signature_bytes)`.
pub type SignedHandleRelease = (String, Address, PublicKey, Hash32, Vec<u8>);

/// Signs the release of `raw_handle` with the account key derived from `owner_seed`.
pub fn sign_handle_release(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    raw_handle: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedHandleRelease, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    let mut kp = crate::keys::account_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = handle_release_digest(chain, &name, &owner, fee, &salt);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), tx_id, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_normalization_pricing_and_signing_work() {
        assert_eq!(normalize_xcr_handle("@Alice.XCR").as_deref(), Some("alice"));
        assert_eq!(
            normalize_xcr_handle("bob_2027").as_deref(),
            Some("bob_2027")
        );
        assert!(normalize_xcr_handle("ab").is_none());
        assert!(normalize_xcr_handle("address").is_none());
        assert!(normalize_xcr_handle("node").is_none());

        assert_eq!(
            registration_fee_for_handle("dao"),
            Amount::from_credits(1).unwrap()
        );
        assert_eq!(
            registration_fee_for_handle("alice"),
            Amount::from_chips(10).unwrap()
        );

        let stealth_uri = xcr_crypto::StealthKeypair::from_seed(&[0x77; 32])
            .meta_address()
            .to_uri();
        let (name, owner, pk, _fee, digest, sig) =
            sign_handle_register(&crate::TEST_CHAIN, &[0x77; 32], "@Sam.xcr", &stealth_uri)
                .unwrap();
        assert_eq!(name, "sam");
        assert!(verify_handle_sig(&pk, &owner, &digest, &sig));

        let fee = Amount::from_bits(10);
        let (name, owner, pk, digest, sig) =
            sign_handle_release(&crate::TEST_CHAIN, &[0x77; 32], "@Sam.xcr", fee, [3; 16]).unwrap();
        assert_eq!(name, "sam");
        assert!(verify_handle_sig(&pk, &owner, &digest, &sig));
        assert_ne!(
            digest,
            handle_release_digest(&crate::TEST_CHAIN, "sam", &owner, fee, &[4; 16])
        );
    }
}
