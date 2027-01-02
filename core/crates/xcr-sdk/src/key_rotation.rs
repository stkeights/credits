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

//! The rules for this feature live in [`xcr_contracts::key_rotation`], a crate that cannot reach
//! files, sockets, clocks or randomness. They are re-exported here so wallet code keeps one import
//! path.
//!
//! [`plan_key_change`] and [`plan_escape_registration`] build the two requests a wallet sends,
//! after checking what a wallet can check itself. Nodes refuse both until a signalled upgrade
//! switches key rotation on (`docs/KEY_ROTATION_PLAN.md`); until then, the way to retire an
//! exposed key is to move to a new wallet.

// Explicit re-exports from `xcr_contracts::key_rotation`: intentionally excludes unsealed
// in-memory FORS signers (`sign_escape_root_pop`, `sign_key_rotation_with_escape`,
// `sign_key_rotation_with_escape_to_keypair`, `sign_escape_root_replace`) so ALL SDK FORS
// signing is strictly sealed behind `&mut FileForsLeafStore`.
pub use xcr_contracts::key_rotation::{
    AccountKeys, ESCAPE_KEY_SHAKE256_TAG, ESCAPE_KEY_TAG, ESCAPE_ROOT_REPLACE_TAG, EscapeKeyKind,
    EscapeRootError, KEY_RECORD_COMMITMENT_TAG, KeyRecord, KeyRotationError, MAX_ESCAPE_SIGNATURES,
    MAX_MULTISIG_FORS_ESCAPE_USES, MULTISIG_ESCAPE_POLICY_TAG, MultisigEscapePolicy,
    MultisigEscapeShare, NotRotated, RotationLimits, SignedEscapeRootReplace, authorised_spend_key,
    check_escape_root_registration, check_escape_root_registration_with_pop,
    check_escape_root_replacement, check_escape_root_replacement_with_pop, check_key_rotation,
    check_multisig_escape_registration, check_multisig_escape_rotation,
    check_multisig_escape_rotation_with_nullifiers, escape_keypair, escape_keypair_shake256,
    escape_root_pop_digest, escape_root_register_digest, escape_root_register_digest_for,
    escape_root_replace_digest, escape_sig_use_nullifier, key_record_commitment,
    key_rotation_digest_with_fee, may_act, multisig_fors_use_nullifier, next_escape_sig_nullifier,
    sign_escape_root_pop_durable, sign_escape_root_register, sign_escape_root_replace_durable,
    sign_key_rotation, sign_key_rotation_with_keypairs, verify_account_sig, verify_account_sig_in,
    verify_agile_account_sig, verify_agile_account_sig_in, verify_escape_root_pop,
};

use xcr_contracts::keys::account_keypair;
use xcr_crypto::{
    ForsFewTimeKeypair, ForsHashSuite, KeyRotationCert, Keypair, PublicKey, RotationAuth,
    Signature, SignatureScheme,
};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};

use crate::fors_leaf_store::{FileForsLeafStore, MAX_FORS_USES};
use crate::wallet_keys::{account_keypair_for_scheme, slh_dsa_256s_account_keypair};

/// Signs the change of `account`'s key from the key of the wallet seed `current_seed` to the key
/// of `new_seed`, for the seal of `epoch`. `record` is the account's key record as the network
/// holds it (`GetKeyRecord`), `None` if its key never changed.
///
/// A wallet that has changed its key once must name its account: the address is still the hash
/// of the account's first key, not of the key the wallet now holds.
pub fn plan_key_change(
    chain: &ChainDomain,
    account: &Address,
    record: Option<&KeyRecord>,
    current_seed: &[u8; 32],
    new_seed: &[u8; 32],
    epoch: EpochId,
) -> Result<KeyRotationCert, String> {
    let current = account_keypair(current_seed).public_key();
    if !authorised_spend_key(account, record, &current) {
        return Err(format!(
            "this wallet's key is not the current key of account {}: open the wallet that \
             holds it, or name the account this wallet's key belongs to",
            account.short_hex()
        ));
    }
    if account_keypair(new_seed).public_key() == current {
        return Err("the new wallet holds the same key as the current one".to_owned());
    }
    if record.is_some_and(|r| r.escape_signed_only) {
        return Err(
            "this account accepts only key changes signed by its escape key; this wallet \
             signs with its current key"
                .to_owned(),
        );
    }
    let generation = match record {
        None => 1,
        Some(r) => r
            .generation
            .checked_add(1)
            .ok_or_else(|| "this account cannot change its key again".to_owned())?,
    };
    sign_key_rotation(chain, account, generation, current_seed, new_seed, epoch)
        .map_err(str::to_owned)
}

/// A signed escape key registration: what `RegisterEscapeKey` carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeRegistration {
    pub tx_id: Hash32,
    pub account: Address,
    pub pubkey: PublicKey,
    pub escape_root: Hash32,
    pub fee: Amount,
    pub escape_signed_only: bool,
    pub sig: Vec<u8>,
}

/// Signs registering the escape key derived from the wallet seed `seed` for the wallet's own
/// account, paying `fee`. With `escape_signed_only` the account takes key changes signed by the
/// escape key only, from then on. `record` is the account's key record (`GetKeyRecord`).
///
/// An escape key is registered once, before the account's key first changes.
pub fn plan_escape_registration(
    chain: &ChainDomain,
    seed: &[u8; 32],
    record: Option<&KeyRecord>,
    fee: Amount,
    escape_signed_only: bool,
) -> Result<EscapeRegistration, String> {
    if record.is_some_and(|r| r.escape_root.is_some()) {
        return Err("this account already has an escape key; it is registered once".to_owned());
    }
    if record.is_some() {
        return Err(
            "this account has changed its key: an escape key is registered before the first \
             change"
                .to_owned(),
        );
    }
    let escape = escape_keypair(seed).public_key();
    let (account, pubkey, tx_id, sig) =
        sign_escape_root_register(chain, seed, &escape, fee, escape_signed_only);
    Ok(EscapeRegistration {
        tx_id,
        account,
        pubkey,
        escape_root: escape.root,
        fee,
        escape_signed_only,
        sig,
    })
}

/// Signs registering the century-hardened **`FORS-SHAKE256-32x8`** (`ForsHashSuite::Shake256V2`)
/// escape key derived from `seed` for the wallet's account, immune to a Year-150 SHA-256 break
/// (`[S5-E5]`, `[S1-C05]`).
pub fn plan_escape_registration_shake256(
    chain: &ChainDomain,
    seed: &[u8; 32],
    record: Option<&KeyRecord>,
    fee: Amount,
    escape_signed_only: bool,
) -> Result<EscapeRegistration, String> {
    if record.is_some_and(|r| r.escape_root.is_some()) {
        return Err("this account already has an escape key; it is registered once".to_owned());
    }
    if record.is_some() {
        return Err(
            "this account has changed its key: an escape key is registered before the first \
             change"
                .to_owned(),
        );
    }
    let escape = escape_keypair_shake256(seed).public_key();
    let (account, pubkey, tx_id, sig) =
        sign_escape_root_register(chain, seed, &escape, fee, escape_signed_only);
    Ok(EscapeRegistration {
        tx_id,
        account,
        pubkey,
        escape_root: escape.root,
        fee,
        escape_signed_only,
        sig,
    })
}

/// Signs a suite-agile key change of `account` from `(current_seed, current_scheme)` to
/// `(new_seed, new_scheme)` (supporting `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`,
/// and NIST Level-5 post-lattice **`SlhDsa256s` `0x07`**, `[S5-E5]`).
#[allow(clippy::too_many_arguments)]
pub fn plan_key_change_with_scheme(
    chain: &ChainDomain,
    account: &Address,
    record: Option<&KeyRecord>,
    current_seed: &[u8; 32],
    current_scheme: SignatureScheme,
    new_seed: &[u8; 32],
    new_scheme: SignatureScheme,
    epoch: EpochId,
) -> Result<KeyRotationCert, String> {
    let mut outgoing = account_keypair_for_scheme(current_seed, current_scheme)
        .ok_or_else(|| format!("unsupported outgoing account scheme: {current_scheme:?}"))?;
    let mut incoming = account_keypair_for_scheme(new_seed, new_scheme)
        .ok_or_else(|| format!("unsupported incoming account scheme: {new_scheme:?}"))?;
    let current = outgoing.public_key();
    if !authorised_spend_key(account, record, &current) {
        return Err(format!(
            "this wallet's key is not the current key of account {}: open the wallet that \
             holds it, or name the account this wallet's key belongs to",
            account.short_hex()
        ));
    }
    if incoming.public_key() == current {
        return Err("the new wallet holds the same key as the current one".to_owned());
    }
    if record.is_some_and(|r| r.escape_signed_only) {
        return Err(
            "this account accepts only key changes signed by its escape key; use \
             plan_escape_key_change_durable instead"
                .to_owned(),
        );
    }
    let generation = match record {
        None => 1,
        Some(r) => r
            .generation
            .checked_add(1)
            .ok_or_else(|| "this account cannot change its key again".to_owned())?,
    };
    sign_key_rotation_with_keypairs(
        chain,
        account,
        generation,
        &mut outgoing,
        &mut incoming,
        epoch,
    )
    .map_err(str::to_owned)
}

/// Convenience planner migrating `account` directly from its active scheme (`Hybrid65`,
/// `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`) to NIST Level-5 post-lattice **`SLH-DSA-256s`
/// (`0x07`)** (`[S5-E5]`).
pub fn plan_post_lattice_migration(
    chain: &ChainDomain,
    account: &Address,
    record: Option<&KeyRecord>,
    current_seed: &[u8; 32],
    new_seed: &[u8; 32],
    epoch: EpochId,
) -> Result<KeyRotationCert, String> {
    let current_scheme = record.map_or(xcr_contracts::keys::ACCOUNT_SCHEME, |r| {
        r.active_pubkey.scheme
    });
    plan_key_change_with_scheme(
        chain,
        account,
        record,
        current_seed,
        current_scheme,
        new_seed,
        SignatureScheme::SlhDsa256s,
        epoch,
    )
}

/// Durably reserves a FORS signature slot in `fors_store` (write-before-sign, clamped to
/// [`MAX_FORS_USES`] = `4`) and signs an emergency or `--escape-only` key rotation of `account`
/// authorized by its registered hash-based FORS escape key (`FORS-SHA256` or `FORS-SHAKE256`) to
/// any stateless PQ target scheme (including `SLH-DSA-256s` `0x07`).
///
/// This is the **sole** SDK entrypoint for single-signer FORS escape key rotations: no unsealed
/// in-memory FORS bypass is exposed (`ID-06`, AGENTS.md §5.3).
#[allow(clippy::too_many_arguments)]
pub fn plan_escape_key_change_durable(
    chain: &ChainDomain,
    account: &Address,
    record: &KeyRecord,
    escape: &mut ForsFewTimeKeypair,
    fors_store: &mut FileForsLeafStore,
    max_signatures: u32,
    new_seed: &[u8; 32],
    new_scheme: SignatureScheme,
    epoch: EpochId,
) -> Result<KeyRotationCert, String> {
    let Some(expected_escape_root) = record.escape_root else {
        return Err("this account has no escape key registered".to_owned());
    };
    if escape.public_key().root != expected_escape_root {
        return Err("that is not the escape key this account registered".to_owned());
    }
    let mut incoming = account_keypair_for_scheme(new_seed, new_scheme)
        .ok_or_else(|| format!("unsupported incoming account scheme: {new_scheme:?}"))?;
    let new_pubkey = incoming.public_key();
    if new_pubkey == record.active_pubkey {
        return Err("the new key is the same as the account's current key".to_owned());
    }
    let generation = record
        .generation
        .checked_add(1)
        .ok_or_else(|| "this account cannot change its key again".to_owned())?;
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        &record.active_pubkey,
        &new_pubkey,
        epoch,
    );
    let new_key_pop_sig = incoming
        .sign_self_contained(digest.as_bytes())
        .ok_or_else(|| {
            "only stateless post-quantum account keys can sign a key change".to_owned()
        })?;
    let escape_sig = fors_store
        .sign_escape_with_max(escape, digest.as_bytes(), max_signatures)
        .map_err(|e| e.to_string())?;
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey: record.active_pubkey,
        new_pubkey,
        effective_epoch: epoch,
        auth: RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        },
        new_key_pop_sig,
    })
}

/// Durably reserves slot `0` in `fors_store` (write-before-sign) and signs the mandatory
/// `XCRPOP01` FORS proof-of-possession over [`escape_root_pop_digest`], returning canonical wire
/// bytes (`9,248 B` for `FORS-SHA256` or `9,249 B` versioned for `FORS-SHAKE256`).
pub fn plan_escape_root_pop_durable(
    chain: &ChainDomain,
    account: &Address,
    escape: &mut ForsFewTimeKeypair,
    fors_store: &mut FileForsLeafStore,
) -> Result<Vec<u8>, String> {
    let root = escape.public_key().root;
    let digest = escape_root_pop_digest(chain, account, &root);
    let sig = fors_store
        .sign_escape_pop(escape, digest.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(encode_fors_wire_sig(escape.hash_suite(), &sig))
}

/// Atomically locks `old_fors_store`, reconciles PoP-vs-rotation usage (`<= MAX_FORS_USES`),
/// computes [`escape_root_replace_digest`] bound to the exact locked on-chain `escape_sig_slot`,
/// durably persists `used + 1` BEFORE signing under `old_escape`, and returns
/// `(escape_sig_slot, tx_id, encoded_old_escape_sig)`.
#[allow(clippy::too_many_arguments)]
pub fn plan_escape_root_replace_durable(
    chain: &ChainDomain,
    account: &Address,
    record: &KeyRecord,
    old_escape: &mut ForsFewTimeKeypair,
    old_fors_store: &mut FileForsLeafStore,
    new_escape_root: &Hash32,
    fee: Amount,
    pop_already_consumed: bool,
) -> Result<(u8, Hash32, Vec<u8>), String> {
    let Some(expected_old_root) = record.escape_root else {
        return Err("this account has no escape key registered to replace".to_owned());
    };
    let old_root = old_escape.public_key().root;
    if old_root != expected_old_root {
        return Err("that is not the escape key this account registered".to_owned());
    }
    if *new_escape_root == Hash32::ZERO || *new_escape_root == old_root {
        return Err(
            "new escape key root must be non-zero and distinct from current root".to_owned(),
        );
    }
    let mut tx_id = Hash32::ZERO;
    let (slot, sig) = old_fors_store
        .sign_escape_slot_locked(old_escape, pop_already_consumed, MAX_FORS_USES, |slot| {
            tx_id =
                escape_root_replace_digest(chain, account, &old_root, new_escape_root, fee, slot);
            Ok(tx_id.as_bytes().to_vec())
        })
        .map_err(|e| e.to_string())?;
    Ok((
        slot,
        tx_id,
        encode_fors_wire_sig(old_escape.hash_suite(), &sig),
    ))
}

fn encode_fors_wire_sig(suite: ForsHashSuite, sig: &xcr_crypto::ForsFewTimeSignature) -> Vec<u8> {
    match suite {
        ForsHashSuite::Sha256V1 => sig.to_bytes(),
        ForsHashSuite::Shake256V2 => sig.to_versioned_bytes(ForsHashSuite::Shake256V2),
    }
}

/// Builds a validated canonical [`MultisigEscapePolicy`] binding a `HybridMultisig` account to
/// `escape_threshold`-of-`n` pure hash-based escape keys (`FORS-SHA256`, `FORS-SHAKE256`,
/// `SLH-DSA-128s`, and/or `SLH-DSA-256s`).
pub fn plan_multisig_escape_policy(
    account: Address,
    escape_threshold: u8,
    escape_keys: Vec<EscapeKeyKind>,
    escape_signed_only: bool,
) -> Result<MultisigEscapePolicy, String> {
    MultisigEscapePolicy::new(account, escape_threshold, escape_keys, escape_signed_only)
        .ok_or_else(|| {
            "invalid multisig escape policy (check threshold, duplicate/zero roots, or max members)"
                .to_owned()
        })
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by NIST Level-5 **`SLH-DSA-256s`
/// (`0x07`)** member escape keys derived from `member_seeds` (`[S5-E5]`, `[S1-C05]`).
pub fn plan_multisig_escape_policy_slh_dsa_256s(
    account: Address,
    escape_threshold: u8,
    member_seeds: &[[u8; 32]],
    escape_signed_only: bool,
) -> Result<MultisigEscapePolicy, String> {
    let keys: Vec<EscapeKeyKind> = member_seeds
        .iter()
        .map(|s| {
            EscapeKeyKind::SlhDsa256sKey(slh_dsa_256s_account_keypair(s).public_key().merkle_root)
        })
        .collect();
    plan_multisig_escape_policy(account, escape_threshold, keys, escape_signed_only)
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by century-hardened
/// **`FORS-SHAKE256-32x8`** member escape roots derived from `member_seeds` (`[S5-E5]`, `[S1-C05]`).
pub fn plan_multisig_escape_policy_fors_shake256(
    account: Address,
    escape_threshold: u8,
    member_seeds: &[[u8; 32]],
    escape_signed_only: bool,
) -> Result<MultisigEscapePolicy, String> {
    let keys: Vec<EscapeKeyKind> = member_seeds
        .iter()
        .map(|s| EscapeKeyKind::ForsShake256Root(escape_keypair_shake256(s).public_key().root))
        .collect();
    plan_multisig_escape_policy(account, escape_threshold, keys, escape_signed_only)
}

/// Computes `(next_generation, signing_digest, new_key_pop_sig)` for an emergency
/// [`MultisigEscapePolicy`] rotation to `new_kp` (e.g. `SLH-DSA-256s` `0x07`).
pub fn multisig_escape_rotation_digest_and_pop(
    chain: &ChainDomain,
    account: &Address,
    record: &KeyRecord,
    new_kp: &mut Keypair,
    epoch: EpochId,
) -> Result<(u32, Hash32, Signature), String> {
    let generation = record
        .generation
        .checked_add(1)
        .ok_or_else(|| "this account cannot change its key again".to_owned())?;
    let new_pubkey = new_kp.public_key();
    if new_pubkey == record.active_pubkey {
        return Err("the new key is the same as the current key".to_owned());
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        &record.active_pubkey,
        &new_pubkey,
        epoch,
    );
    let pop_sig = new_kp
        .sign_self_contained(digest.as_bytes())
        .ok_or_else(|| "new key must be a stateless post-quantum key".to_owned())?;
    Ok((generation, digest, pop_sig))
}

/// Signs one [`MultisigEscapeShare::SlhDsa`] escape share at policy index `index` using a
/// stateless `SLH-DSA-256s` (or `SLH-DSA-128s`) member keypair.
pub fn sign_multisig_escape_share_slh_dsa(
    index: u8,
    digest: &Hash32,
    member_kp: &mut Keypair,
) -> Result<MultisigEscapeShare, String> {
    if !matches!(
        member_kp.public_key().scheme,
        SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s
    ) {
        return Err("member keypair must use SLH-DSA or SLH-DSA-256s".to_owned());
    }
    let signature = member_kp
        .sign_self_contained(digest.as_bytes())
        .ok_or_else(|| "failed to sign SLH-DSA multisig escape share".to_owned())?;
    Ok(MultisigEscapeShare::SlhDsa { index, signature })
}

/// Signs one [`MultisigEscapeShare::Fors`] escape share at policy index `index` using a
/// `FORS-SHA256` or `FORS-SHAKE256` escape keypair backed by a durable `&mut FileForsLeafStore`
/// (write-before-sign, clamped to [`MAX_FORS_USES`] = `4`, `ID-06`).
///
/// This is the **sole** SDK entrypoint for FORS multisig escape shares: no unsealed in-memory
/// FORS bypass is exposed.
pub fn sign_multisig_escape_share_fors_durable(
    index: u8,
    digest: &Hash32,
    escape: &mut ForsFewTimeKeypair,
    fors_store: &mut FileForsLeafStore,
    max_signatures: u32,
) -> Result<MultisigEscapeShare, String> {
    let escape_sig = fors_store
        .sign_escape_with_max(escape, digest.as_bytes(), max_signatures)
        .map_err(|e| e.to_string())?;
    Ok(MultisigEscapeShare::Fors {
        index,
        escape_pubkey: escape.public_key(),
        escape_sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainDomain = crate::TEST_CHAIN;
    const OLD: [u8; 32] = [1; 32];
    const NEW: [u8; 32] = [2; 32];

    #[test]
    fn a_wallet_builds_a_key_change_only_with_the_accounts_current_key() {
        let account = account_keypair(&OLD).address();
        let cert = plan_key_change(&CHAIN, &account, None, &OLD, &NEW, EpochId(3)).unwrap();
        assert_eq!(cert.generation, 1);
        assert_eq!(cert.new_pubkey, account_keypair(&NEW).public_key());
        let record = check_key_rotation(
            &CHAIN,
            &account,
            None,
            &cert,
            EpochId(3),
            &RotationLimits {
                max_future_epochs: 0,
                max_age_epochs: 0,
                allowed_new_schemes: &[xcr_contracts::keys::ACCOUNT_SCHEME],
                escape_signed_only: false,
            },
        )
        .unwrap();
        // After the change the old wallet can no longer build one; the new wallet can, naming
        // the account.
        assert!(
            plan_key_change(&CHAIN, &account, Some(&record), &OLD, &[3; 32], EpochId(4)).is_err()
        );
        let next =
            plan_key_change(&CHAIN, &account, Some(&record), &NEW, &[3; 32], EpochId(4)).unwrap();
        assert_eq!(next.generation, 2);
        assert!(plan_key_change(&CHAIN, &account, None, &OLD, &OLD, EpochId(3)).is_err());
        let escape_only = KeyRecord {
            escape_signed_only: true,
            ..record
        };
        assert!(
            plan_key_change(
                &CHAIN,
                &account,
                Some(&escape_only),
                &NEW,
                &[3; 32],
                EpochId(4)
            )
            .is_err()
        );
    }

    #[test]
    fn an_escape_key_is_registered_once_before_the_first_change() {
        let fee = Amount::from_bits(10);
        let reg = plan_escape_registration(&CHAIN, &OLD, None, fee, true).unwrap();
        assert_eq!(reg.account, account_keypair(&OLD).address());
        assert_eq!(reg.escape_root, escape_keypair(&OLD).public_key().root);
        assert!(
            check_escape_root_registration(
                &CHAIN,
                &reg.account,
                None,
                &reg.pubkey,
                &reg.escape_root,
                fee,
                true,
                &reg.sig
            )
            .is_ok()
        );
        let rotated = KeyRecord {
            generation: 1,
            active_pubkey: account_keypair(&NEW).public_key(),
            escape_root: None,
            escape_signed_only: false,
        };
        assert!(plan_escape_registration(&CHAIN, &OLD, Some(&rotated), fee, false).is_err());
    }

    #[test]
    fn post_lattice_slh_dsa_256s_migration_and_escape_only_rotation_work_end_to_end() {
        let account = account_keypair(&OLD).address();
        let all_schemes = &[
            xcr_contracts::keys::ACCOUNT_SCHEME,
            SignatureScheme::HybridMlDsa87,
            SignatureScheme::SlhDsa,
            SignatureScheme::SlhDsa256s,
        ];
        let limits = RotationLimits {
            max_future_epochs: 0,
            max_age_epochs: 10,
            allowed_new_schemes: all_schemes,
            escape_signed_only: false,
        };

        // 1. Direct routine migration Hybrid65 -> SLH-DSA-256s (0x07):
        let cert = plan_post_lattice_migration(&CHAIN, &account, None, &OLD, &NEW, EpochId(5))
            .expect("plan Hybrid65 -> SLH-DSA-256s migration");
        assert_eq!(cert.new_pubkey.scheme, SignatureScheme::SlhDsa256s);
        let rec1 = check_key_rotation(&CHAIN, &account, None, &cert, EpochId(5), &limits)
            .expect("SLH-DSA-256s rotation cert checks out");
        assert_eq!(rec1.active_pubkey.scheme, SignatureScheme::SlhDsa256s);

        // 2. Escape-only account unblocked via SHAKE256 FORS -> SLH-DSA-256s rotation:
        let fee = Amount::from_bits(10);
        let reg = plan_escape_registration_shake256(&CHAIN, &OLD, None, fee, true).unwrap();
        let escape_only_rec = check_escape_root_registration(
            &CHAIN,
            &reg.account,
            None,
            &reg.pubkey,
            &reg.escape_root,
            fee,
            true,
            &reg.sig,
        )
        .unwrap();
        assert!(escape_only_rec.escape_signed_only);
        // Routine rotation is refused on escape-only accounts:
        assert!(
            plan_post_lattice_migration(
                &CHAIN,
                &account,
                Some(&escape_only_rec),
                &OLD,
                &NEW,
                EpochId(6)
            )
            .is_err()
        );
        // Escape-key rotation succeeds via durable FileForsLeafStore and migrates straight to SLH-DSA-256s:
        let dir = std::env::temp_dir().join(format!(
            "xcr-sdk-key-rot-post-lattice-{}",
            std::process::id() ^ 0x3C3C
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut fors_store = FileForsLeafStore::open(&dir).unwrap();
        let mut escape_kp = escape_keypair_shake256(&OLD);
        fors_store
            .register_new_key(&escape_kp.public_key().root)
            .unwrap();
        let esc_cert = plan_escape_key_change_durable(
            &CHAIN,
            &account,
            &escape_only_rec,
            &mut escape_kp,
            &mut fors_store,
            MAX_FORS_USES,
            &NEW,
            SignatureScheme::SlhDsa256s,
            EpochId(6),
        )
        .expect("escape-only rotation to SLH-DSA-256s");
        let rec_esc = check_key_rotation(
            &CHAIN,
            &account,
            Some(&escape_only_rec),
            &esc_cert,
            EpochId(6),
            &limits,
        )
        .expect("escape rotation cert verifies cleanly");
        assert_eq!(rec_esc.generation, 1);
        assert_eq!(rec_esc.active_pubkey.scheme, SignatureScheme::SlhDsa256s);

        // 3. MultisigEscapePolicy with FORS-SHAKE256 + SLH-DSA-256s verifies with nullifier tracking!
        let m1_seed = [0xA1; 32];
        let m2_seed = [0xA2; 32];
        let mut fors_m1 = escape_keypair_shake256(&m1_seed);
        fors_store
            .register_new_key(&fors_m1.public_key().root)
            .unwrap();
        let mut slh_m2 = slh_dsa_256s_account_keypair(&m2_seed);
        let ms_account = Address::from_bytes([0xBB; 32]);
        let policy = plan_multisig_escape_policy(
            ms_account,
            2,
            vec![
                EscapeKeyKind::ForsShake256Root(fors_m1.public_key().root),
                EscapeKeyKind::SlhDsa256sKey(slh_m2.public_key().merkle_root),
            ],
            true,
        )
        .unwrap();
        let ms_record = KeyRecord {
            generation: 0,
            active_pubkey: PublicKey {
                scheme: SignatureScheme::HybridMultisig,
                merkle_root: Hash32::from_bytes([0xCC; 32]),
            },
            escape_root: Some(policy.commitment()),
            escape_signed_only: true,
        };
        let mut target_kp = slh_dsa_256s_account_keypair(&[0xD1; 32]);
        let (generation, digest, pop_sig) = multisig_escape_rotation_digest_and_pop(
            &CHAIN,
            &ms_account,
            &ms_record,
            &mut target_kp,
            EpochId(10),
        )
        .unwrap();
        // Match sorted canonical indices in `policy.escape_keys`:
        let fors_idx = policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
            .unwrap() as u8;
        let slh_idx = policy
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
            .unwrap() as u8;
        let mut shares = vec![
            sign_multisig_escape_share_fors_durable(
                fors_idx,
                &digest,
                &mut fors_m1,
                &mut fors_store,
                MAX_FORS_USES,
            )
            .unwrap(),
            sign_multisig_escape_share_slh_dsa(slh_idx, &digest, &mut slh_m2).unwrap(),
        ];
        shares.sort_by_key(MultisigEscapeShare::index);
        let (new_rec, nfs) = check_multisig_escape_rotation_with_nullifiers(
            &CHAIN,
            &ms_account,
            Some(&ms_record),
            &ms_record.active_pubkey,
            &target_kp.public_key(),
            generation,
            EpochId(10),
            EpochId(10),
            &limits,
            &policy,
            &shares,
            &pop_sig,
            |_| false,
        )
        .expect("2-of-2 FORS-SHAKE256 + SLH-DSA-256s multisig escape verifies");
        assert_eq!(new_rec.active_pubkey, target_kp.public_key());
        assert!(!nfs.is_empty(), "FORS escape must emit nullifiers");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn durable_fors_escape_key_change_and_multisig_share_persist_across_restart() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-sdk-key-rot-fors-{}",
            std::process::id() ^ 0x5A5A
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = FileForsLeafStore::open(&dir).unwrap();

        let account = account_keypair(&OLD).address();
        let fee = Amount::from_bits(10);
        let reg = plan_escape_registration_shake256(&CHAIN, &OLD, None, fee, true).unwrap();
        let escape_only_rec = check_escape_root_registration(
            &CHAIN,
            &reg.account,
            None,
            &reg.pubkey,
            &reg.escape_root,
            fee,
            true,
            &reg.sig,
        )
        .unwrap();

        let mut escape_kp = escape_keypair_shake256(&OLD);
        let escape_root = escape_kp.public_key().root;
        store.register_new_key(&escape_root).unwrap();

        let cert = plan_escape_key_change_durable(
            &CHAIN,
            &account,
            &escape_only_rec,
            &mut escape_kp,
            &mut store,
            1,
            &NEW,
            SignatureScheme::SlhDsa256s,
            EpochId(7),
        )
        .expect("first durable FORS escape rotation succeeds");
        let limits = RotationLimits {
            max_future_epochs: 0,
            max_age_epochs: 10,
            allowed_new_schemes: &[SignatureScheme::SlhDsa256s],
            escape_signed_only: true,
        };
        check_key_rotation(
            &CHAIN,
            &account,
            Some(&escape_only_rec),
            &cert,
            EpochId(7),
            &limits,
        )
        .expect("durable FORS escape cert verifies");

        // Simulate process restart with a fresh `ForsFewTimeKeypair` and `FileForsLeafStore`:
        // persisted counter == 1 prevents reusing the single-use escape budget (`ID-06`).
        let mut restarted_store = FileForsLeafStore::open(&dir).unwrap();
        assert_eq!(restarted_store.used_signatures(&escape_root).unwrap(), 1);
        let mut restarted_kp = escape_keypair_shake256(&OLD);
        assert!(
            plan_escape_key_change_durable(
                &CHAIN,
                &account,
                &escape_only_rec,
                &mut restarted_kp,
                &mut restarted_store,
                1,
                &[0x33; 32],
                SignatureScheme::SlhDsa256s,
                EpochId(8),
            )
            .is_err(),
            "second durable FORS escape sign beyond budget must fail after restart"
        );

        // Multisig FORS escape share also persists durably across restart.
        let mut ms_fors = escape_keypair_shake256(&[0xE1; 32]);
        let ms_root = ms_fors.public_key().root;
        restarted_store.register_new_key(&ms_root).unwrap();
        let digest = Hash32::from_bytes([0x42; 32]);
        let share = sign_multisig_escape_share_fors_durable(
            0,
            &digest,
            &mut ms_fors,
            &mut restarted_store,
            1,
        )
        .expect("first durable multisig FORS share succeeds");
        assert_eq!(share.index(), 0);
        let mut ms_fors_restarted = escape_keypair_shake256(&[0xE1; 32]);
        let mut reopened_for_ms = FileForsLeafStore::open(&dir).unwrap();
        assert!(
            sign_multisig_escape_share_fors_durable(
                0,
                &digest,
                &mut ms_fors_restarted,
                &mut reopened_for_ms,
                1,
            )
            .is_err(),
            "multisig FORS share budget must persist across restart"
        );

        // Sealed PoP + escape-root replacement end-to-end: 1 PoP + 3 locked replacements = 4 (MAX_FORS_USES),
        // then 5th total use fails closed!
        let mut pop_esc = escape_keypair_shake256(&[0xF1; 32]);
        let pop_root = pop_esc.public_key().root;
        reopened_for_ms.register_new_key(&pop_root).unwrap();
        let pop_bytes =
            plan_escape_root_pop_durable(&CHAIN, &account, &mut pop_esc, &mut reopened_for_ms)
                .unwrap();
        assert!(verify_escape_root_pop(
            &CHAIN, &account, &pop_root, &pop_bytes
        ));
        assert_eq!(reopened_for_ms.used_signatures(&pop_root).unwrap(), 1);
        let pop_rec = KeyRecord {
            generation: 0,
            active_pubkey: account_keypair(&OLD).public_key(),
            escape_root: Some(pop_root),
            escape_signed_only: true,
        };
        for expected_slot in 0..3u8 {
            let new_root = Hash32([0x50 + expected_slot; 32]);
            let (slot, _tx_id, sig_bytes) = plan_escape_root_replace_durable(
                &CHAIN,
                &account,
                &pop_rec,
                &mut pop_esc,
                &mut reopened_for_ms,
                &new_root,
                fee,
                true,
            )
            .unwrap();
            assert_eq!(slot, expected_slot);
            check_escape_root_replacement(
                &CHAIN,
                &account,
                &pop_rec,
                &pop_esc.public_key(),
                &new_root,
                fee,
                slot,
                &sig_bytes,
            )
            .expect("locked escape replacement signature verifies");
        }
        assert_eq!(
            reopened_for_ms.used_signatures(&pop_root).unwrap(),
            MAX_FORS_USES
        );
        assert!(
            plan_escape_root_replace_durable(
                &CHAIN,
                &account,
                &pop_rec,
                &mut pop_esc,
                &mut reopened_for_ms,
                &Hash32([0x99; 32]),
                fee,
                true,
            )
            .is_err(),
            "exceeding MAX_FORS_USES (1 PoP + 3 replacements) must fail closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
