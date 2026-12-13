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

//! Script vaults: lock funds under a CredScript and spend them with a witness that satisfies
//! it.

use std::collections::BTreeMap;

use xcr_contracts::credscript::{
    CredScript, decode_witness_stack, script_vault_lock_digest, script_vault_spend_digest,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, StoredScriptVault, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, opened_marker, reject, unchanged};

/// `LockScriptVault`: moves `amount` from the depositor's Account into a vault that only a
/// witness for the script with `script_hash` can spend, and records that the vault was opened.
pub fn lock(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.script_vaults.contains_key(vault_id) {
        return unchanged(state, *vault_id, *amount, "CredScript vault already locked");
    }
    if state.spent_nullifiers.contains(&opened_marker(vault_id)) {
        return reject(
            state,
            *vault_id,
            "this vault was locked before and has since been spent",
        );
    }
    let expected_id = script_vault_lock_digest(chain, depositor, script_hash, *amount, *fee, salt);
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| depositor_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, depositor, depositor_pubkey)
        || expected_id != *vault_id
        || !sig_ok
        || amount.is_zero()
        || *fee < ctx.min_fee
    {
        return reject(state, *vault_id, "invalid CredScript vault lock signature");
    }
    let Some(total_debit) = amount.checked_add(*fee) else {
        return reject(state, *vault_id, "amount overflow");
    };
    let Some(dep_bal) = state.accounts.get(depositor).map(|p| p.state.balance) else {
        return reject(state, *vault_id, "depositor Pocket not found");
    };
    let Some(new_dep_bal) = dep_bal.checked_sub(total_debit) else {
        return reject(state, *vault_id, "insufficient Pocket balance");
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![
            WalRecord::UpsertScriptVault {
                vault: StoredScriptVault {
                    vault_id: *vault_id,
                    depositor: *depositor,
                    script_hash: *script_hash,
                    amount: *amount,
                    spent: false,
                },
                account_updates: vec![(*depositor, new_dep_bal)],
                fee_burned: fs.burned,
            },
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![opened_marker(vault_id)],
            },
        ],
        Some(fs),
        *vault_id,
        *amount,
        "CredScript P2SH smart vault locked on-chain",
    )
}

/// `SpendScriptVault`: pays an unspent vault out in full to registered Accounts, when the
/// witness satisfies the vault's script at the seal's time.
pub fn spend(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes,
        witness_bytes,
        payouts,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if !ctx.demo_fiat_mediator_enabled {
        let demo_med_seed = xcr_crypto::domain_hash(
            "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
            &[b"xcr-mainnet-2027-bisq-mediator-council"],
        )
        .0;
        let demo_med_pk = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::AccountSchnorr25519,
            demo_med_seed,
        )
        .public_key();
        if script_bytes
            .windows(32)
            .any(|w| w == demo_med_pk.merkle_root.as_bytes())
        {
            return reject(
                state,
                *vault_id,
                "demo P2P fiat mediator key is disabled on Mainnet",
            );
        }
    }
    let Some(existing) = state.script_vaults.get(vault_id) else {
        return reject(state, *vault_id, "CredScript vault not found");
    };
    if existing.spent {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *vault_id,
            amount: existing.amount,
            new_state_root: state.state_merkle_root(),
            message: "CredScript vault already spent".to_owned(),
        });
    }
    let Some(script) = CredScript::from_bytes(script_bytes) else {
        return reject(state, *vault_id, "malformed CredScript bytecode");
    };
    if script.script_hash() != existing.script_hash {
        return reject(state, *vault_id, "script_hash mismatch against P2SH vault");
    }
    let Some(witness) = decode_witness_stack(witness_bytes) else {
        return reject(state, *vault_id, "malformed CredScript witness");
    };
    if payouts.is_empty() {
        return reject(state, *vault_id, "CredScript payouts must not be empty");
    }
    let mut sum_payout = Amount::ZERO;
    for (dest, amt) in payouts {
        if amt.is_zero() || !state.accounts.contains_key(dest) {
            return reject(state, *vault_id, "unregistered or zero payout recipient");
        }
        let Some(next) = sum_payout.checked_add(*amt) else {
            return reject(state, *vault_id, "payout sum overflow");
        };
        sum_payout = next;
    }
    if sum_payout != existing.amount {
        return reject(
            state,
            *vault_id,
            "payout sum must equal exact vault balance",
        );
    }
    let spend_digest = script_vault_spend_digest(chain, vault_id, payouts);
    if !script.evaluate_payouts(&witness, &spend_digest, ctx.now_unix, payouts) {
        return reject(state, *vault_id, "CredScript predicate evaluated to false");
    }
    // An Account paid twice is credited both payouts on one update.
    let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
    for (dest, amt) in payouts {
        let held = bal_map
            .get(dest)
            .copied()
            .or_else(|| state.accounts.get(dest).map(|p| p.state.balance));
        let Some(cur) = held else {
            return reject(state, *vault_id, "a payout has no Pocket to be paid into");
        };
        let Some(next_bal) = cur.checked_add(*amt) else {
            return reject(state, *vault_id, "CredScript payout balance overflow");
        };
        bal_map.insert(*dest, next_bal);
    }
    let updates: Vec<_> = bal_map.into_iter().collect();
    let mut spent_vault = existing.clone();
    spent_vault.spent = true;
    Change::receipt(
        vec![WalRecord::UpsertScriptVault {
            vault: spent_vault,
            account_updates: updates,
            fee_burned: Amount::ZERO,
        }],
        None,
        *vault_id,
        existing.amount,
        format!(
            "CredScript smart vault spent across {} recipient(s)",
            payouts.len()
        ),
    )
}

#[cfg(test)]
mod state_07_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::credscript::{CredOp, encode_witness_stack, sign_script_vault_lock};
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, EpochId};

    #[test]
    fn require_recipient_rejects_multi_output_siphon_state_07() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let attacker = account_keypair(&[0x33; 32]);
        let mut state = LedgerState::new();
        let amt = Amount::from_credits(10).unwrap();
        let init_bal = Amount::from_credits(20).unwrap();
        for kp in [&alice, &bob, &attacker] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(init_bal, init_bal),
                },
                true,
            );
        }

        let script = CredScript::new(vec![CredOp::RequireRecipient(bob.address())]).unwrap();
        let script_hash = script.script_hash();
        let (depositor, depositor_pubkey, vault_id, signature_bytes) = sign_script_vault_lock(
            &chain,
            &[0x11; 32],
            &script_hash,
            amt,
            ctx.min_fee,
            [0x44; 16],
        );
        let lock_req = NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash,
            amount: amt,
            fee: ctx.min_fee,
            salt: [0x44; 16],
            signature_bytes,
        };
        let Outcome::Write(c1) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("lock must succeed");
        };
        for r in c1.records {
            state.apply_in_memory(r, true);
        }

        // Attempt to siphon 9.999999 XCR to attacker while paying 1 bit to bob as payouts[0]:
        let siphon_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&[]),
            payouts: vec![
                (bob.address(), Amount::from_bits(1)),
                (
                    attacker.address(),
                    amt.checked_sub(Amount::from_bits(1)).unwrap(),
                ),
            ],
        };
        match spend(&chain, &siphon_req, &state, &ctx) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "multi-output RequireRecipient siphon must be rejected"
                );
            }
            other => panic!("expected rejection, got {other:?}"),
        }

        // Paying 100% to bob succeeds.
        let valid_req = NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&[]),
            payouts: vec![(bob.address(), amt)],
        };
        assert!(matches!(
            spend(&chain, &valid_req, &state, &ctx),
            Outcome::Write(_)
        ));
    }
}
