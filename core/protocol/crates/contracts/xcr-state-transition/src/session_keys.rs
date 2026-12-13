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

//! Limited keys: spending within an owner's grant, revoking it, and reading its state.

use std::collections::BTreeMap;

use xcr_contracts::fee_sponsorship::covered_fee_digest;
use xcr_contracts::key_rotation::may_act;
use xcr_contracts::session_keys::{
    LimitedKeyGrant, limited_key_revoke_digest, limited_key_spend_digest,
};
use xcr_crypto::Signature;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_state::{LedgerState, StoredLimitedKeySpend, StoredSessionState, WalRecord};
use xcr_wire_protocol::rpc::{MAX_LIMITED_KEY_QUERY, NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// Most an uncovered limited-key spend may pay in fees, as a multiple of the minimum fee.
pub const LIMITED_KEY_MAX_FEE_MULTIPLE: u64 = 4;

/// Answers `GetLimitedKeyStates`: how much of each limited key has been spent and whether it
/// was revoked. Read-only. A key the ledger has never seen reports nothing spent.
pub fn limited_key_states(state: &LedgerState, session_ids: &[Hash32]) -> NodeRpcResponse {
    let states = session_ids
        .iter()
        .take(MAX_LIMITED_KEY_QUERY)
        .map(|id| match state.session_states.get(id) {
            Some(s) => (*id, s.cumulative_spent, s.revoked),
            None => (*id, Amount::ZERO, false),
        })
        .collect();
    NodeRpcResponse::LimitedKeyStates { states }
}

/// A limited key's cap and end date: the owner's latest change if there is one, else the
/// grant's own.
pub fn effective_limits(state: &LedgerState, grant: &LimitedKeyGrant) -> (Amount, u64) {
    match state.limited_key_limits.get(&grant.session_id) {
        Some(l) => (l.max_spend, l.expiry_unix),
        None => (grant.max_spend, grant.expiry_unix),
    }
}

/// `ExecuteLimitedKey`: the owner revokes a limited key, or the key spends from the owner's
/// Account within its cap and end date. A spend writes the key's new state and balances, then a
/// note of the payment for the owner.
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        grant_bytes,
        session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt,
        actor_pubkey,
        actor_signature_bytes,
        sponsor,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(grant) = LimitedKeyGrant::from_bytes_in(state, chain, grant_bytes) else {
        return reject(state, *session_id, "invalid LimitedKeyGrant");
    };
    if grant.session_id != *session_id {
        return reject(state, *session_id, "session_id mismatch");
    }
    let Some(actor_sig) = Signature::from_bytes(actor_signature_bytes) else {
        return reject(state, *session_id, "malformed signature");
    };
    let cur_state = state
        .session_states
        .get(session_id)
        .cloned()
        .unwrap_or(StoredSessionState {
            session_id: *session_id,
            cumulative_spent: Amount::ZERO,
            revoked: false,
        });

    if *is_revoke {
        if cur_state.revoked {
            return unchanged(
                state,
                *session_id,
                Amount::ZERO,
                "limited key already revoked",
            );
        }
        if !may_act(state, &grant.owner, actor_pubkey)
            || !actor_pubkey.verify(
                limited_key_revoke_digest(chain, session_id).as_bytes(),
                &actor_sig,
            )
        {
            return reject(
                state,
                *session_id,
                "only Pocket owner can revoke limited key",
            );
        }
        if !state.wallet_holds_xcr(&grant.owner) && !state.session_states.contains_key(session_id) {
            return reject(
                state,
                *session_id,
                "revoking an unused limited key requires a funded owner wallet",
            );
        }
        let mut rev = cur_state;
        rev.revoked = true;
        let rev_tx = limited_key_revoke_digest(chain, session_id);
        return Change::receipt(
            vec![WalRecord::UpsertSessionState {
                tx_id: rev_tx,
                state: rev,
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            }],
            None,
            *session_id,
            Amount::ZERO,
            "limited key revoked in 1-RTT",
        );
    }

    if state.spent_nullifiers.contains(spend_id) {
        // Not accepted, and not prefixed "rejected:" either.
        return Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: *spend_id,
            amount: *amount,
            new_state_root: state.state_merkle_root(),
            message: "session spend already finalized".to_owned(),
        });
    }
    // The owner may have changed the cap and end date since issuing the key.
    let (max_spend, expiry_unix) = effective_limits(state, &grant);
    if cur_state.revoked || ctx.now_unix > expiry_unix {
        return reject(state, *spend_id, "limited key revoked or expired");
    }
    if let Some(allowed) = grant.allowed_recipient
        && allowed != *recipient
    {
        return reject(state, *spend_id, "recipient violates session policy");
    }
    let expected_spend =
        limited_key_spend_digest(chain, session_id, recipient, *amount, spend_salt);
    if amount.is_zero()
        || *fee < ctx.min_fee
        || *actor_pubkey != grant.session_pubkey
        || expected_spend != *spend_id
        || !actor_pubkey.verify(expected_spend.as_bytes(), &actor_sig)
    {
        return reject(state, *spend_id, "invalid limited key spend signature");
    }
    // The key's signature doesn't cover the fee, so whoever relays a spend could pick it.
    // Unless someone covers it (their signature binds the fee), the fee comes out of the
    // key's limit and may be at most a few times the minimum. Otherwise a relayer could
    // charge the owner any fee, outside the limit they agreed to.
    if sponsor.is_none()
        && fee.bits()
            > ctx
                .min_fee
                .bits()
                .saturating_mul(LIMITED_KEY_MAX_FEE_MULTIPLE)
    {
        return reject(state, *spend_id, "limited key spend fee too high");
    }
    let charged = if sponsor.is_some() {
        Some(*amount)
    } else {
        amount.checked_add(*fee)
    };
    let Some(new_cum) = charged.and_then(|c| cur_state.cumulative_spent.checked_add(c)) else {
        return reject(state, *spend_id, "cumulative spend overflow");
    };
    if new_cum > max_spend {
        return reject(state, *spend_id, "exceeds limited key max_spend allowance");
    }
    if !state.accounts.contains_key(recipient) {
        return reject(state, *spend_id, "recipient Pocket not found");
    }

    let mut bal_map: BTreeMap<Address, Amount> = BTreeMap::new();
    let Some(owner_cur) = state.accounts.get(&grant.owner).map(|p| p.state.balance) else {
        return reject(state, *spend_id, "owner Pocket not found");
    };

    if let Some((sp_addr, sp_pk, sp_sig_bytes)) = sponsor {
        let Some(sp_sig) = Signature::from_bytes(sp_sig_bytes) else {
            return reject(state, *spend_id, "malformed sponsor sig");
        };
        if !may_act(state, sp_addr, sp_pk)
            || !sp_pk.verify(
                covered_fee_digest(chain, spend_id, *fee).as_bytes(),
                &sp_sig,
            )
        {
            return reject(state, *spend_id, "invalid covered-fee signature");
        }
        let Some(new_owner_bal) = owner_cur.checked_sub(*amount) else {
            return reject(state, *spend_id, "insufficient owner balance");
        };
        bal_map.insert(grant.owner, new_owner_bal);
        let sp_cur = bal_map
            .get(sp_addr)
            .copied()
            .or_else(|| state.accounts.get(sp_addr).map(|p| p.state.balance))
            .unwrap_or(Amount::ZERO);
        let Some(new_sp_bal) = sp_cur.checked_sub(*fee) else {
            return reject(state, *spend_id, "fee coverer has insufficient balance");
        };
        bal_map.insert(*sp_addr, new_sp_bal);
    } else {
        let Some(tot) = amount.checked_add(*fee) else {
            return reject(state, *spend_id, "overflow");
        };
        let Some(new_owner_bal) = owner_cur.checked_sub(tot) else {
            return reject(state, *spend_id, "insufficient owner balance");
        };
        bal_map.insert(grant.owner, new_owner_bal);
    }

    let held = bal_map
        .get(recipient)
        .copied()
        .or_else(|| state.accounts.get(recipient).map(|p| p.state.balance));
    let Some(rcv_cur) = held else {
        return reject(
            state,
            *spend_id,
            "the recipient has no Pocket to be paid into",
        );
    };
    // The owner and the sponsor are debited only by the record below. Refuse first when the
    // recipient cannot hold the payment, so neither of those debits is written.
    let Some(credited) = rcv_cur.checked_add(*amount) else {
        return reject(
            state,
            *spend_id,
            "the payment does not fit in the recipient balance",
        );
    };
    bal_map.insert(*recipient, credited);

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let sponsored_tag = if sponsor.is_some() {
        " [fee covered]"
    } else {
        ""
    };
    Change::receipt(
        vec![
            WalRecord::UpsertSessionState {
                tx_id: *spend_id,
                state: StoredSessionState {
                    session_id: *session_id,
                    cumulative_spent: new_cum,
                    revoked: false,
                },
                account_updates: bal_map.into_iter().collect(),
                fee_burned: fs.burned,
            },
            // A note of the payment, so the key's owner can see what it was spent on.
            WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
                session_id: *session_id,
                spend_id: *spend_id,
                recipient: *recipient,
                amount: *amount,
                fee: if sponsor.is_some() {
                    Amount::ZERO
                } else {
                    *fee
                },
                unix: ctx.now_unix,
            }),
        ],
        Some(fs),
        *spend_id,
        *amount,
        format!(
            "scoped session spend settled ({} / {} used){sponsored_tag}",
            new_cum.format_symbolic(),
            max_spend.format_symbolic()
        ),
    )
}

#[cfg(test)]
mod tests {
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::fee_sponsorship::sign_covered_fee;
    use xcr_contracts::keys::account_keypair;
    use xcr_contracts::session_keys::LimitedKeyGrant;
    use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId};
    use xcr_state::{LedgerState, WalRecord};
    use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

    use crate::{Ctx, Outcome};

    const NOW: u64 = 1_800_000_000;
    const OWNER: [u8; 32] = [1; 32];
    const SHOP: [u8; 32] = [2; 32];
    const PARENT: [u8; 32] = [3; 32];

    fn credits(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn fund(state: &mut LedgerState, seed: &[u8; 32], balance: Amount) -> Address {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, Amount::from_bits(u64::MAX)),
            },
            true,
        );
        kp.address()
    }

    fn ctx() -> Ctx {
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }

    fn balance(state: &LedgerState, addr: &Address) -> Amount {
        state.accounts.get(addr).expect("pocket").state.balance
    }

    fn spend(
        chain: &ChainDomain,
        grant: &LimitedKeyGrant,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        covered_by: Option<&[u8; 32]>,
    ) -> NodeRpcRequest {
        let (spend_id, actor_signature_bytes) = grant
            .sign_session_spend(chain, recipient, amount, [8; 16])
            .unwrap();
        NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id,
            recipient,
            amount,
            fee,
            spend_salt: [8; 16],
            actor_pubkey: grant.session_pubkey,
            actor_signature_bytes,
            sponsor: covered_by.map(|seed| sign_covered_fee(chain, seed, &spend_id, fee)),
        }
    }

    #[test]
    fn spend_rejects_when_the_recipient_credit_would_overflow() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let ctx = ctx();
        let amount = credits(1);
        for covered in [false, true] {
            let mut state = LedgerState::new();
            let owner = fund(&mut state, &OWNER, credits(50));
            let shop = fund(&mut state, &SHOP, Amount::from_bits(u64::MAX));
            let parent = fund(&mut state, &PARENT, credits(50));
            let grant =
                LimitedKeyGrant::issue(&chain, &OWNER, credits(10), None, NOW + 3_600, [4; 32])
                    .unwrap();
            let req = spend(
                &chain,
                &grant,
                shop,
                amount,
                ctx.min_fee,
                covered.then_some(&PARENT),
            );
            let owner_before = balance(&state, &owner);
            let shop_before = balance(&state, &shop);
            let parent_before = balance(&state, &parent);
            match super::execute(&chain, &req, &state, &ctx) {
                Outcome::Answer(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    message,
                    ..
                }) => {
                    assert_eq!(
                        message,
                        "rejected: the payment does not fit in the recipient balance"
                    );
                }
                other => panic!("covered={covered}: expected rejection, got {other:?}"),
            }
            assert_eq!(balance(&state, &owner), owner_before);
            assert_eq!(balance(&state, &shop), shop_before);
            assert_eq!(balance(&state, &parent), parent_before);
            assert!(state.session_states.is_empty());
            assert!(state.spent_nullifiers.is_empty());
        }
    }

    #[test]
    fn spend_pays_the_recipient_when_the_credit_fits_exactly() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let ctx = ctx();
        let amount = credits(1);
        let mut state = LedgerState::new();
        let owner = fund(&mut state, &OWNER, credits(50));
        let shop = fund(
            &mut state,
            &SHOP,
            Amount::from_bits(u64::MAX - amount.bits()),
        );
        let parent = fund(&mut state, &PARENT, credits(50));
        let grant = LimitedKeyGrant::issue(&chain, &OWNER, credits(10), None, NOW + 3_600, [4; 32])
            .unwrap();
        let req = spend(&chain, &grant, shop, amount, ctx.min_fee, Some(&PARENT));
        let Outcome::Write(change) = super::execute(&chain, &req, &state, &ctx) else {
            panic!("a credit that lands on the maximum must be accepted");
        };
        let WalRecord::UpsertSessionState {
            account_updates, ..
        } = &change.records[0]
        else {
            panic!("session state record");
        };
        assert!(
            account_updates
                .iter()
                .any(|(addr, bal)| { *addr == shop && *bal == Amount::from_bits(u64::MAX) })
        );
        assert!(
            account_updates
                .iter()
                .any(|(addr, bal)| *addr == owner && *bal == credits(49))
        );
        assert!(account_updates.iter().any(|(addr, bal)| {
            *addr == parent && *bal == credits(50).checked_sub(ctx.min_fee).unwrap()
        }));
    }
}
