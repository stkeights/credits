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

//! The rules for this feature live in [`xcr_contracts::key_rotation`], a crate that cannot reach
//! files, sockets, clocks or randomness. They are re-exported here so wallet code keeps one import
//! path.
//!
//! [`plan_key_change`] and [`plan_escape_registration`] build the two requests a wallet sends,
//! after checking what a wallet can check itself. Nodes refuse both until a signalled upgrade
//! switches key rotation on (`docs/KEY_ROTATION_PLAN.md`); until then, the way to retire an
//! exposed key is to move to a new wallet.

pub use xcr_contracts::key_rotation::*;

use xcr_contracts::keys::account_keypair;
use xcr_crypto::{
    ForsFewTimeKeypair, KeyRotationCert, Keypair, PublicKey, Signature, SignatureScheme,
};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};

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
             plan_escape_key_change instead"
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

/// Signs an emergency or `--escape-only` key rotation of `account` authorized by its registered
/// hash-based FORS escape key (`FORS-SHA256` or `FORS-SHAKE256`) to any stateless PQ target
/// scheme (including `SLH-DSA-256s` `0x07`), resolving `[S5-E5]`'s `--escape-only` lockout!
pub fn plan_escape_key_change(
    chain: &ChainDomain,
    account: &Address,
    record: &KeyRecord,
    escape: &mut ForsFewTimeKeypair,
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
    if incoming.public_key() == record.active_pubkey {
        return Err("the new key is the same as the account's current key".to_owned());
    }
    let generation = record
        .generation
        .checked_add(1)
        .ok_or_else(|| "this account cannot change its key again".to_owned())?;
    sign_key_rotation_with_escape_to_keypair(
        chain,
        account,
        generation,
        &record.active_pubkey,
        escape,
        &mut incoming,
        epoch,
    )
    .map_err(str::to_owned)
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
/// `FORS-SHA256` or `FORS-SHAKE256` escape keypair.
pub fn sign_multisig_escape_share_fors(
    index: u8,
    digest: &Hash32,
    escape: &mut ForsFewTimeKeypair,
) -> Result<MultisigEscapeShare, String> {
    let escape_sig = escape
        .sign(digest.as_bytes())
        .map_err(|_| "FORS escape signature budget exhausted".to_owned())?;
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
        // Escape-key rotation succeeds and migrates straight to SLH-DSA-256s:
        let mut escape_kp = escape_keypair_shake256(&OLD);
        let esc_cert = plan_escape_key_change(
            &CHAIN,
            &account,
            &escape_only_rec,
            &mut escape_kp,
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
            sign_multisig_escape_share_fors(fors_idx, &digest, &mut fors_m1).unwrap(),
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
    }
}
