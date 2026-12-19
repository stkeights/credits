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

//! Changing an account's key without changing its address (RPC tags 213-215,
//! `docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5).
//!
//! - `RotateAccountKey`: runs a key rotation certificate
//!   ([`xcr_contracts::key_rotation::check_key_rotation`]) in the seal of its epoch and stores
//!   the account's new key record. The seal reserves the account's Account (a key change spends
//!   from it), so no payment signed by the old key is voted on across the change, and from this
//!   seal on every check of "may this key act for this account" takes the new key only. The
//!   change charges the network's base fee from the Account and counts as a sign of life for the
//!   account's inheritance plan.
//! - `RegisterEscapeKey`: registers the account's hash-only escape key, once
//!   ([`xcr_contracts::key_rotation::check_escape_root_registration`]), optionally accepting
//!   only escape-signed key changes from then on.
//! - `ReplaceEscapeKey`: replaces the escape root, signed by the current escape key
//!   ([`xcr_contracts::key_rotation::check_escape_root_replacement`]); consumes one FORS budget
//!   slot under the old root.
//! - `GetKeyRecord`: read-only.
//!
//! Both operations are refused, with [`NOT_ACTIVE`], until a signalled upgrade switches key
//! rotation on (`xcr_consensus::KeyRotationRules::enabled`). Refused too, for now: accounts
//! whose key is a multisig policy (`docs/KEY_ROTATION_PLAN.md` §4, problem 12), and accounts
//! whose Account is archived (revive it first).

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use xcr_contracts::key_rotation::{
    MultisigEscapePolicy, MultisigEscapeShare, RotationLimits, check_escape_root_registration,
    check_escape_root_replacement, check_key_rotation, check_multisig_escape_registration,
    check_multisig_escape_rotation_with_nullifiers, escape_root_pop_digest,
    escape_root_register_digest_for, escape_sig_use_nullifier, next_escape_sig_nullifier,
};
use xcr_crypto::{
    ForsFewTimePublicKey, ForsFewTimeSignature, KeyRotationCert, PublicKey, RotationAuth,
    Signature, SignatureScheme,
};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_key_rotation::{
    EscapeKeyRegistrationWire, EscapeKeyReplacementWire, KeyRotationWire,
};

use crate::inheritance::touch_owner_liveness;
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, unchanged};

/// Verifies a FORS proof-of-possession signature over [`escape_root_pop_digest`] for `escape_root`.
pub fn verify_escape_root_pop(
    chain: &ChainDomain,
    account: &Address,
    escape_root: &Hash32,
    pop_sig_bytes: &[u8],
) -> bool {
    if *escape_root == Hash32::ZERO {
        return false;
    }
    let Some(sig) = ForsFewTimeSignature::from_bytes(pop_sig_bytes) else {
        return false;
    };
    let digest = escape_root_pop_digest(chain, account, escape_root);
    let pk = ForsFewTimePublicKey { root: *escape_root };
    pk.verify(digest.as_bytes(), &sig)
}

/// What a node answers to a key change or escape key registration before key rotation is
/// switched on.
pub const NOT_ACTIVE: &str = "key rotation is built but not active on this network: it \
    switches on only through a signalled upgrade (docs/UPGRADES.md section 3); until then \
    move funds to a new wallet to retire an exposed key (docs/GETTING_STARTED.md section 6)";

/// The post-quantum-safe schemes an account may rotate to: default hybrid ML-DSA-65,
/// hash-based FIPS 205 SLH-DSA-SHAKE-128s/f or NIST Level-5 SLH-DSA-SHAKE-256s (post-lattice
/// fallback), or NIST Category-5 Hybrid ML-DSA-87.
const ALLOWED_NEW_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::HybridSchnorr25519MlDsa65,
    SignatureScheme::SlhDsa,
    SignatureScheme::SlhDsa256s,
    SignatureScheme::HybridMlDsa87,
];

/// Post-quantum-safe destination schemes for a `HybridMultisig` account rotating via its
/// [`MultisigEscapePolicy`] (`[C-05]`): any post-quantum single-signer fallback (`SLH-DSA-256s`,
/// `SLH-DSA-128s/f`, `HybridMlDsa87`, `HybridSchnorr25519MlDsa65`) or a fresh `HybridMultisig`.
const ALLOWED_MULTISIG_ESCAPE_NEW_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::HybridSchnorr25519MlDsa65,
    SignatureScheme::SlhDsa,
    SignatureScheme::SlhDsa256s,
    SignatureScheme::HybridMlDsa87,
    SignatureScheme::HybridMultisig,
];

/// A key rotation request run in the seal of `epoch`, or `None` for any other request.
pub fn execute_at_epoch(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::RotateAccountKey(w) => rotate(chain, w, state, ctx, epoch),
        NodeRpcRequest::RegisterEscapeKey(r) => register_escape_key(chain, r, state, ctx, epoch),
        NodeRpcRequest::ReplaceEscapeKey(r) => replace_escape_key(chain, r, state, ctx, epoch),
        NodeRpcRequest::GetKeyRecord { account } => {
            Outcome::Answer(NodeRpcResponse::KeyRecordInfo {
                account: *account,
                record: state.key_records.get(account).copied(),
            })
        }
        _ => return None,
    })
}

/// The id of a key change: the digest both its keys signed.
pub fn rotation_id(chain: &ChainDomain, w: &KeyRotationWire) -> Hash32 {
    KeyRotationCert::signing_digest(
        chain,
        &w.account,
        w.generation,
        &w.previous_pubkey,
        &w.new_pubkey,
        w.effective_epoch,
    )
}

/// `RotateAccountKey`: one `SetKeyRecord` record, and the plan's heartbeat if it has one.
pub fn rotate(
    chain: &ChainDomain,
    w: &KeyRotationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let id = rotation_id(chain, w);
    if !ctx.key_rotation.enabled {
        return reject(state, id, NOT_ACTIVE);
    }
    let Some(cert) = w.to_cert() else {
        return reject(state, id, "malformed key change certificate");
    };
    let account = cert.account;
    let Some(stored) = state.accounts.get(&account) else {
        return reject(
            state,
            id,
            "the account has no Pocket here: revive an archived Pocket before changing its key",
        );
    };
    if stored.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            id,
            "a multisig account can't change its key yet: change the policy by moving to a new \
             multisig account",
        );
    }
    if ctx.hybrid_accounts_only && !cert.new_pubkey.scheme.is_pq_safe() {
        return reject(
            state,
            id,
            "the new key's signature scheme must be post-quantum safe on this network",
        );
    }
    let limits = RotationLimits {
        max_future_epochs: ctx.key_rotation.max_future_epochs,
        max_age_epochs: ctx.key_rotation.max_age_epochs,
        allowed_new_schemes: ALLOWED_NEW_SCHEMES,
        escape_signed_only: ctx.key_rotation.escape_signed_only,
    };
    let record = match check_key_rotation(
        chain,
        &account,
        state.key_records.get(&account),
        &cert,
        epoch,
        &limits,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, id, &e.to_string()),
    };
    let escape_nullifier = if matches!(cert.auth, RotationAuth::PostLatticeEscape { .. }) {
        let Some(root) = record.escape_root else {
            return reject(state, id, "this account has no escape key registered");
        };
        match next_escape_sig_nullifier(&root, |n| state.spent_nullifiers.contains(n)) {
            Ok(n) => Some(n),
            Err(e) => return reject(state, id, &e.to_string()),
        }
    } else {
        None
    };
    let fee = ctx.min_fee;
    let new_bal = match debit_balance_checked(state, &account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(id),
        address: account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(account, new_bal)],
    }];
    if let Some(nullifier) = escape_nullifier {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![nullifier],
        });
    }
    // The owner acting is a sign of life for their inheritance plan (`docs/KEY_ROTATION_PLAN.md`
    // §3).
    records.extend(touch_owner_liveness(state, &account, epoch));
    Change::receipt(
        records,
        Some(fs),
        id,
        fee,
        format!(
            "account key changed (change {}): from this seal only the new key can act for {}",
            record.generation,
            account.short_hex()
        ),
    )
}

/// `RegisterEscapeKey`: one `SetKeyRecord` record.
pub fn register_escape_key(
    chain: &ChainDomain,
    r: &EscapeKeyRegistrationWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(
            state,
            r.tx_id,
            Amount::ZERO,
            "escape key already registered",
        );
    }
    let Some(stored) = state.accounts.get(&r.account) else {
        return reject(state, r.tx_id, "account not found");
    };
    if stored.public_key.scheme == SignatureScheme::HybridMultisig {
        return reject(
            state,
            r.tx_id,
            "a multisig account can't register an escape key yet",
        );
    }
    if r.fee < ctx.min_fee {
        return reject(state, r.tx_id, "fee below the base fee");
    }
    let expected = xcr_contracts::key_rotation::escape_root_register_digest_for(
        chain,
        &r.account,
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
    );
    if expected != r.tx_id {
        return reject(state, r.tx_id, "escape key registration id mismatch");
    }
    if r.escape_root == Hash32::ZERO {
        return reject(state, r.tx_id, "invalid all-zero escape key root");
    }
    let new_bal = match debit_balance_checked(state, &r.account, r.fee) {
        Ok(b) => b,
        Err(err) => return reject(state, r.tx_id, err),
    };
    // Verify signature and fee BEFORE scanning `state.key_records`.
    let record = match check_escape_root_registration(
        chain,
        &r.account,
        state.key_records.get(&r.account),
        &r.pubkey,
        &r.escape_root,
        r.fee,
        r.escape_signed_only,
        &r.sig,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    if state
        .key_records
        .iter()
        .any(|(addr, rec)| addr != &r.account && rec.escape_root == Some(r.escape_root))
    {
        return reject(
            state,
            r.tx_id,
            "escape key root is already registered to another account",
        );
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, r.fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(r.tx_id),
        address: r.account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(r.account, new_bal)],
    }];
    records.extend(touch_owner_liveness(state, &r.account, epoch));
    Change::receipt(
        records,
        Some(fs),
        r.tx_id,
        r.fee,
        if r.escape_signed_only {
            "escape key registered; this account now accepts only key changes it signs"
        } else {
            "escape key registered"
        },
    )
}

/// `ReplaceEscapeKey`: one `SetKeyRecord` plus a FORS-use nullifier under the old root.
pub fn replace_escape_key(
    chain: &ChainDomain,
    r: &EscapeKeyReplacementWire,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    if !ctx.key_rotation.enabled {
        return reject(state, r.tx_id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&r.tx_id) {
        return unchanged(state, r.tx_id, Amount::ZERO, "escape key already replaced");
    }
    if !state.accounts.contains_key(&r.account) {
        return reject(state, r.tx_id, "account not found");
    }
    if r.fee < ctx.min_fee {
        return reject(state, r.tx_id, "fee below the base fee");
    }
    let expected = xcr_contracts::key_rotation::escape_root_replace_digest(
        chain,
        &r.account,
        &r.old_escape_root,
        &r.new_escape_root,
        r.fee,
        r.escape_sig_slot,
    );
    if expected != r.tx_id {
        return reject(state, r.tx_id, "escape key replacement id mismatch");
    }
    let Some(current) = state.key_records.get(&r.account) else {
        return reject(state, r.tx_id, "this account has no escape key to replace");
    };
    if current.escape_root != Some(r.old_escape_root) {
        return reject(
            state,
            r.tx_id,
            "old escape key root does not match the record",
        );
    }
    if r.new_escape_root == Hash32::ZERO || r.new_escape_root == r.old_escape_root {
        return reject(state, r.tx_id, "invalid escape key root");
    }
    let nullifier = escape_sig_use_nullifier(&r.old_escape_root, r.escape_sig_slot);
    if state.spent_nullifiers.contains(&nullifier) {
        return reject(
            state,
            r.tx_id,
            "that escape signature budget slot is already used",
        );
    }
    // Prefer the next free slot so replacements cannot skip ahead and strand earlier budget.
    match next_escape_sig_nullifier(&r.old_escape_root, |n| state.spent_nullifiers.contains(n)) {
        Ok(next) if next == nullifier => {}
        Ok(_) => {
            return reject(
                state,
                r.tx_id,
                "escape signature budget slot is not the next unused slot",
            );
        }
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    }
    let new_bal = match debit_balance_checked(state, &r.account, r.fee) {
        Ok(b) => b,
        Err(err) => return reject(state, r.tx_id, err),
    };
    // Verify signature and fee BEFORE scanning `state.key_records`.
    let record = match check_escape_root_replacement(
        chain,
        &r.account,
        current,
        &ForsFewTimePublicKey {
            root: r.old_escape_root,
        },
        &r.new_escape_root,
        r.fee,
        r.escape_sig_slot,
        &r.escape_sig,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, r.tx_id, &e.to_string()),
    };
    if state
        .key_records
        .iter()
        .any(|(addr, rec)| addr != &r.account && rec.escape_root == Some(r.new_escape_root))
    {
        return reject(
            state,
            r.tx_id,
            "escape key root is already registered to another account",
        );
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, r.fee);
    let mut records = vec![
        WalRecord::SetKeyRecord {
            tx_id: Some(r.tx_id),
            address: r.account,
            record,
            fee_burned: fs.burned,
            account_updates: vec![(r.account, new_bal)],
        },
        WalRecord::RecordSpentNullifiers {
            nullifiers: vec![nullifier],
        },
    ];
    records.extend(touch_owner_liveness(state, &r.account, epoch));
    Change::receipt(
        records,
        Some(fs),
        r.tx_id,
        r.fee,
        "escape key replaced (escape-signed)",
    )
}

/// Registers a [`MultisigEscapePolicy`] commitment for a `HybridMultisig` account (`[C-05]`).
#[allow(clippy::too_many_arguments)]
pub fn register_multisig_escape_policy(
    chain: &ChainDomain,
    account: &Address,
    presented_pubkey: &PublicKey,
    policy: &MultisigEscapePolicy,
    fee: Amount,
    multisig_sig_bytes: &[u8],
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let commitment = policy.commitment();
    let tx_id = escape_root_register_digest_for(
        chain,
        account,
        presented_pubkey,
        &commitment,
        fee,
        policy.escape_signed_only,
    );
    if !ctx.key_rotation.enabled {
        return reject(state, tx_id, NOT_ACTIVE);
    }
    if state.spent_nullifiers.contains(&tx_id) {
        return unchanged(
            state,
            tx_id,
            Amount::ZERO,
            "multisig escape policy already registered",
        );
    }
    if !state.accounts.contains_key(account) {
        return reject(state, tx_id, "account not found");
    }
    if fee < ctx.min_fee {
        return reject(state, tx_id, "fee below the base fee");
    }
    let new_bal = match debit_balance_checked(state, account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, tx_id, err),
    };
    let record = match check_multisig_escape_registration(
        chain,
        account,
        state.key_records.get(account),
        presented_pubkey,
        policy,
        fee,
        multisig_sig_bytes,
    ) {
        Ok(record) => record,
        Err(e) => return reject(state, tx_id, &e.to_string()),
    };
    if state
        .key_records
        .iter()
        .any(|(addr, rec)| addr != account && rec.escape_root == Some(commitment))
    {
        return reject(
            state,
            tx_id,
            "multisig escape policy commitment is already registered to another account",
        );
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(tx_id),
        address: *account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(*account, new_bal)],
    }];
    records.extend(touch_owner_liveness(state, account, epoch));
    Change::receipt(
        records,
        Some(fs),
        tx_id,
        fee,
        "multisig escape policy registered",
    )
}

/// Rotates a `HybridMultisig` account authorized by its registered [`MultisigEscapePolicy`]
/// using [`check_multisig_escape_rotation_with_nullifiers`], persisting EVERY returned FORS
/// escape-use, revealed-leaf, and member-slot nullifier in `WalRecord::RecordSpentNullifiers`
/// so replaying any FORS escape share fails deterministically on-chain (`[C-05]`).
#[allow(clippy::too_many_arguments)]
pub fn rotate_multisig_with_escape(
    chain: &ChainDomain,
    account: &Address,
    previous_pubkey: &PublicKey,
    new_pubkey: &PublicKey,
    generation: u32,
    effective_epoch: EpochId,
    policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    new_key_pop_sig: &Signature,
    state: &LedgerState,
    ctx: &Ctx,
    epoch: EpochId,
) -> Outcome {
    let id = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
    );
    if !ctx.key_rotation.enabled {
        return reject(state, id, NOT_ACTIVE);
    }
    if !state.accounts.contains_key(account) {
        return reject(
            state,
            id,
            "the account has no Pocket here: revive an archived Pocket before changing its key",
        );
    }
    if ctx.hybrid_accounts_only && !new_pubkey.scheme.is_pq_safe() {
        return reject(
            state,
            id,
            "the new key's signature scheme must be post-quantum safe on this network",
        );
    }
    let limits = RotationLimits {
        max_future_epochs: ctx.key_rotation.max_future_epochs,
        max_age_epochs: ctx.key_rotation.max_age_epochs,
        allowed_new_schemes: ALLOWED_MULTISIG_ESCAPE_NEW_SCHEMES,
        escape_signed_only: ctx.key_rotation.escape_signed_only,
    };
    let (record, fors_nullifiers) = match check_multisig_escape_rotation_with_nullifiers(
        chain,
        account,
        state.key_records.get(account),
        previous_pubkey,
        new_pubkey,
        generation,
        effective_epoch,
        epoch,
        &limits,
        policy,
        escape_shares,
        new_key_pop_sig,
        |nf| state.spent_nullifiers.contains(nf),
    ) {
        Ok(res) => res,
        Err(e) => return reject(state, id, &e.to_string()),
    };
    let fee = ctx.min_fee;
    let new_bal = match debit_balance_checked(state, account, fee) {
        Ok(b) => b,
        Err(err) => return reject(state, id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    let mut records = vec![WalRecord::SetKeyRecord {
        tx_id: Some(id),
        address: *account,
        record,
        fee_burned: fs.burned,
        account_updates: vec![(*account, new_bal)],
    }];
    if !fors_nullifiers.is_empty() {
        records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: fors_nullifiers,
        });
    }
    records.extend(touch_owner_liveness(state, account, epoch));
    Change::receipt(
        records,
        Some(fs),
        id,
        fee,
        format!(
            "multisig key rotated via escape policy (change {}) for {}",
            record.generation,
            account.short_hex()
        ),
    )
}

#[cfg(test)]
mod crypto_03_tests {
    use super::*;
    use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};
    use xcr_contracts::key_rotation::{
        escape_keypair, sign_escape_root_register, sign_key_rotation_with_escape,
    };
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::AccountState;

    #[test]
    fn rejects_cross_account_escape_root_reuse_and_caps_fors_escape_rotations_crypto_03() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules {
            enabled: true,
            max_future_epochs: 4,
            max_age_epochs: 100,
            escape_signed_only: false,
        };
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let alice = account_keypair(&s_alice);
        let bob = account_keypair(&s_bob);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }

        let mut esc = escape_keypair(&s_alice);
        let (_, pubkey, tx_id, sig) =
            sign_escape_root_register(&chain, &s_alice, &esc.public_key(), ctx.min_fee, true);
        let reg_alice = EscapeKeyRegistrationWire {
            tx_id,
            account: alice.address(),
            pubkey,
            escape_root: esc.public_key().root,
            fee: ctx.min_fee,
            escape_signed_only: true,
            sig,
        };
        let Outcome::Write(c_reg) =
            register_escape_key(&chain, &reg_alice, &state, &ctx, EpochId(10))
        else {
            panic!("Alice escape registration must succeed");
        };
        for r in c_reg.records {
            state.apply_in_memory(r, true);
        }

        // Bob tries to register the exact same escape_root -> rejected!
        let (_, b_pk, b_tx, b_sig) =
            sign_escape_root_register(&chain, &s_bob, &esc.public_key(), ctx.min_fee, false);
        let reg_bob_reuse = EscapeKeyRegistrationWire {
            tx_id: b_tx,
            account: bob.address(),
            pubkey: b_pk,
            escape_root: esc.public_key().root,
            fee: ctx.min_fee,
            escape_signed_only: false,
            sig: b_sig,
        };
        match register_escape_key(&chain, &reg_bob_reuse, &state, &ctx, EpochId(10)) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "cross-account escape_root reuse must be rejected"
                );
            }
            other => panic!("expected rejection, got {other:?}"),
        }

        // Alice rotates 8 times with her FORS escape key -> all 8 succeed; 9th is rejected!
        let mut cur_pk = alice.public_key();
        for g in 1..=9u32 {
            let next_seed = [g as u8 + 0x30; 32];
            let cert_res = sign_key_rotation_with_escape(
                &chain,
                &alice.address(),
                g,
                &cur_pk,
                &mut esc,
                &next_seed,
                EpochId(10),
            );
            if g <= 8 {
                let cert = cert_res.unwrap();
                let wire = KeyRotationWire::from_cert(&cert);
                let out = rotate(&chain, &wire, &state, &ctx, EpochId(10));
                let Outcome::Write(ch) = out else {
                    panic!("FORS escape rotation #{g} must succeed");
                };
                for r in ch.records {
                    state.apply_in_memory(r, true);
                }
                cur_pk = account_keypair(&next_seed).public_key();
            } else if let Ok(cert) = cert_res {
                let wire = KeyRotationWire::from_cert(&cert);
                let out = rotate(&chain, &wire, &state, &ctx, EpochId(10));
                match out {
                    Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                        assert!(!accepted, "9th FORS escape signature must be rejected");
                    }
                    other => panic!("expected rejection on 9th FORS rotation, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn allows_post_lattice_rotation_to_slh_dsa_and_hybrid_ml_dsa_87() {
        use xcr_crypto::{Keypair, SlhDsaParams};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let mut ctx = Ctx::new(rules, 1_900_000_000);
        ctx.key_rotation = KeyRotationRules {
            enabled: true,
            max_future_epochs: 4,
            max_age_epochs: 100,
            escape_signed_only: false,
        };

        let s_alice = [0x41; 32];
        let mut alice = account_keypair(&s_alice);
        let addr = alice.address();
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(50).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: alice.public_key(),
                state: AccountState::new(bal, bal),
            },
            true,
        );

        // 1. Rotate off ML-DSA-65 to Category-5 HybridMlDsa87.
        let mut kp87 = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x42; 32]);
        let pk87 = kp87.public_key();
        let d1 = KeyRotationCert::signing_digest(
            &chain,
            &addr,
            1,
            &alice.public_key(),
            &pk87,
            EpochId(10),
        );
        let cert87 = KeyRotationCert {
            account: addr,
            generation: 1,
            previous_pubkey: alice.public_key(),
            new_pubkey: pk87,
            effective_epoch: EpochId(10),
            auth: RotationAuth::OutgoingSpendKey(
                alice.sign_publishing_key_bundle(d1.as_bytes()).unwrap(),
            ),
            new_key_pop_sig: kp87.sign_publishing_key_bundle(d1.as_bytes()).unwrap(),
        };
        let Outcome::Write(ch1) = rotate(
            &chain,
            &KeyRotationWire::from_cert(&cert87),
            &state,
            &ctx,
            EpochId(10),
        ) else {
            panic!("rotation to HybridMlDsa87 must succeed");
        };
        for r in ch1.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.key_records[&addr].active_pubkey, pk87);

        // 2. Rotate off lattices entirely to hash-based FIPS 205 SLH-DSA (SHAKE-128s).
        let mut slh = Keypair::from_slh_dsa_seed(SlhDsaParams::SHAKE_128S, [0x43; 48]);
        let pk_slh = slh.public_key();
        let d2 = KeyRotationCert::signing_digest(&chain, &addr, 2, &pk87, &pk_slh, EpochId(11));
        let cert_slh = KeyRotationCert {
            account: addr,
            generation: 2,
            previous_pubkey: pk87,
            new_pubkey: pk_slh,
            effective_epoch: EpochId(11),
            auth: RotationAuth::OutgoingSpendKey(
                kp87.sign_publishing_key_bundle(d2.as_bytes()).unwrap(),
            ),
            new_key_pop_sig: slh.sign(d2.as_bytes()),
        };
        let Outcome::Write(ch2) = rotate(
            &chain,
            &KeyRotationWire::from_cert(&cert_slh),
            &state,
            &ctx,
            EpochId(11),
        ) else {
            panic!("rotation to hash-based SLH-DSA must succeed");
        };
        for r in ch2.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.key_records[&addr].active_pubkey, pk_slh);
        assert_eq!(state.key_records[&addr].generation, 2);
    }
}
