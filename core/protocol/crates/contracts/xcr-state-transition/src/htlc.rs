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

//! Hash time-locked contracts: lock, claim with the preimage, refund after expiry.

use xcr_contracts::htlc::{htlc_lock_signing_digest, verify_htlc_preimage};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::Signature;
use xcr_primitives::{Amount, ChainDomain};
use xcr_state::{LedgerState, StoredHtlc, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

pub use xcr_state::htlc_opened_marker;

use crate::{Change, Ctx, Outcome, charge_split, reject, unchanged};

/// `LockHtlc`: locks `amount` from the sender's Account until the preimage of `hashlock` is
/// revealed or `expiry_unix` passes.
pub fn lock(chain: &ChainDomain, req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.htlcs.contains_key(escrow_id) {
        return unchanged(
            state,
            *escrow_id,
            *amount,
            "HTLC already locked (idempotent)",
        );
    }
    let marker = htlc_opened_marker(escrow_id.as_bytes());
    if state.spent_nullifiers.contains(&marker) {
        return reject(
            state,
            *escrow_id,
            "HTLC escrow_id was already opened and closed",
        );
    }
    let expected_id = htlc_lock_signing_digest(
        chain,
        sender,
        recipient,
        *amount,
        *fee,
        hashlock,
        *expiry_unix,
        salt,
    );
    let sig_ok = Signature::from_bytes(signature_bytes)
        .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));
    if !may_act(state, sender, sender_pubkey) || expected_id != *escrow_id || !sig_ok {
        return reject(state, *escrow_id, "invalid HTLC lock signature or digest");
    }
    if amount.is_zero() || *fee < ctx.min_fee || *expiry_unix <= ctx.now_unix {
        return reject(
            state,
            *escrow_id,
            "invalid HTLC amount, fee, or past expiry",
        );
    }
    if !state.accounts.contains_key(recipient) {
        return reject(
            state,
            *escrow_id,
            "recipient Pocket must be registered first",
        );
    }
    let Some(total_debit) = amount.checked_add(*fee) else {
        return reject(state, *escrow_id, "HTLC amount overflow");
    };
    let Some(sender_sp) = state.accounts.get(sender) else {
        return reject(state, *escrow_id, "sender Pocket not found");
    };
    let Some(new_sender_bal) = sender_sp.state.balance.checked_sub(total_debit) else {
        return reject(state, *escrow_id, "insufficient Pocket balance for HTLC");
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let htlc = StoredHtlc {
        escrow_id: *escrow_id,
        sender: *sender,
        recipient: *recipient,
        amount: *amount,
        hashlock: *hashlock,
        expiry_unix: *expiry_unix,
        status: 0,
        revealed_preimage: None,
    };
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc,
            account_updates: vec![(*sender, new_sender_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *escrow_id,
        *amount,
        "HTLC conditional escrow locked on-chain",
    )
}

/// `ClaimHtlc`: pays an open HTLC to its recipient against the preimage, before expiry.
pub fn claim(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 1 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already claimed");
    }
    if ctx.now_unix >= existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC timelock has expired; only refund is allowed",
        );
    }
    if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or SHA-256 preimage mismatch",
        );
    }
    let Some(rcv_sp) = state.accounts.get(&existing.recipient) else {
        return reject(state, *escrow_id, "recipient Pocket missing");
    };
    let Some(new_rcv_bal) = rcv_sp.state.balance.checked_add(existing.amount) else {
        return reject(
            state,
            *escrow_id,
            "HTLC claim does not fit in the recipient balance",
        );
    };
    let mut updated = existing.clone();
    updated.status = 1;
    updated.revealed_preimage = Some(*preimage);
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc: updated,
            account_updates: vec![(existing.recipient, new_rcv_bal)],
            fee_burned: Amount::ZERO,
        }],
        None,
        *escrow_id,
        existing.amount,
        "HTLC claimed via SHA-256 preimage (atomic swap preimage revealed)",
    )
}

/// `RefundHtlc`: returns an open HTLC to its sender once it has expired.
pub fn refund(req: &NodeRpcRequest, state: &LedgerState, ctx: &Ctx) -> Outcome {
    let NodeRpcRequest::RefundHtlc { escrow_id } = req else {
        unreachable!("dispatched by request type")
    };
    let Some(existing) = state.htlcs.get(escrow_id) else {
        return reject(state, *escrow_id, "HTLC escrow_id not found");
    };
    if existing.status == 2 {
        return unchanged(state, *escrow_id, existing.amount, "HTLC already refunded");
    }
    if existing.status != 0 || ctx.now_unix < existing.expiry_unix {
        return reject(
            state,
            *escrow_id,
            "HTLC not open or timelock has not expired yet",
        );
    }
    let Some(snd_sp) = state.accounts.get(&existing.sender) else {
        return reject(state, *escrow_id, "sender Pocket missing");
    };
    let Some(new_snd_bal) = snd_sp.state.balance.checked_add(existing.amount) else {
        return reject(
            state,
            *escrow_id,
            "HTLC refund does not fit in the sender balance",
        );
    };
    let mut updated = existing.clone();
    updated.status = 2;
    Change::receipt(
        vec![WalRecord::UpsertHtlc {
            htlc: updated,
            account_updates: vec![(existing.sender, new_snd_bal)],
            fee_burned: Amount::ZERO,
        }],
        None,
        *escrow_id,
        existing.amount,
        "expired HTLC refunded 100% to sender Pocket",
    )
}

/// `GetHtlcs` (the 32 newest by id) and `GetHtlcById`.
pub fn list(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let row = |h: &StoredHtlc| {
        (
            h.escrow_id,
            h.sender,
            h.recipient,
            h.amount,
            h.hashlock,
            h.expiry_unix,
            h.status,
            h.revealed_preimage,
        )
    };
    let escrows = match req {
        NodeRpcRequest::GetHtlcById { escrow_id } => {
            state.htlcs.get(escrow_id).map(row).into_iter().collect()
        }
        _ => state.htlcs.values().rev().take(32).map(row).collect(),
    };
    Outcome::Answer(NodeRpcResponse::HtlcList { escrows })
}

#[cfg(test)]
mod state_02_tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::htlc::sign_htlc_lock;
    use xcr_contracts::keys::account_keypair;
    use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

    #[test]
    fn closed_and_pruned_htlc_cannot_be_replayed_state_02() {
        let chain = NetworkProfile::TestnetBeta.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let rules = schedule.rules_at(EpochId(0));
        let ctx = Ctx::new(rules, 1_900_000_000);
        let alice = account_keypair(&[0x11; 32]);
        let bob = account_keypair(&[0x22; 32]);
        let mut state = LedgerState::new();
        for kp in [&alice, &bob] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_credits(100).unwrap(),
                        Amount::from_credits(100).unwrap(),
                    ),
                },
                true,
            );
        }

        let preimage = [0x55; 32];
        let hashlock = Hash32(xcr_crypto::sha256(&preimage));
        let amount = Amount::from_credits(10).unwrap();
        let fee = ctx.min_fee;
        let expiry = ctx.now_unix + 600;
        let salt = [0x99; 16];
        let (sender, sender_pubkey, escrow_id, signature_bytes) = sign_htlc_lock(
            &chain,
            &[0x11; 32],
            &bob.address(),
            amount,
            fee,
            &hashlock,
            expiry,
            salt,
        );
        let lock_req = NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient: bob.address(),
            amount,
            fee,
            hashlock,
            expiry_unix: expiry,
            salt,
            signature_bytes,
        };

        let Outcome::Write(c1) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("initial HTLC lock must succeed");
        };
        for rec in c1.records {
            state.apply_in_memory(rec, true);
        }
        assert!(
            state
                .spent_nullifiers
                .contains(&htlc_opened_marker(escrow_id.as_bytes()))
        );

        // Claim the HTLC and simulate checkpoint pruning of closed HTLC entries.
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        };
        let Outcome::Write(c2) = claim(&claim_req, &state, &ctx) else {
            panic!("HTLC claim must succeed");
        };
        for rec in c2.records {
            state.apply_in_memory(rec, true);
        }
        state.htlcs.retain(|_, h| h.status == 0);
        assert!(!state.htlcs.contains_key(&escrow_id));

        // Replaying the original LockHtlc after pruning MUST be rejected!
        match lock(&chain, &lock_req, &state, &ctx) {
            Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => {
                assert!(
                    !accepted,
                    "replayed LockHtlc after close+prune must be rejected"
                );
            }
            other => panic!("expected rejected ContractReceipt, got {other:?}"),
        }
    }

    struct OpenHtlc {
        state: LedgerState,
        ctx: Ctx,
        escrow_id: Hash32,
        preimage: [u8; 32],
        sender: Address,
        recipient: Address,
    }

    fn pocket(state: &mut LedgerState, seed: &[u8; 32], balance: Amount) -> Address {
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

    fn balance(state: &LedgerState, addr: &Address) -> Amount {
        state.accounts.get(addr).expect("pocket").state.balance
    }

    /// An open escrow of `amount` between two funded pockets. The sender can cover amount and fee.
    fn open_htlc(recipient_balance: Amount, amount: Amount) -> OpenHtlc {
        let chain = NetworkProfile::TestnetBeta.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let fee = ctx.min_fee;
        let sender_balance = amount
            .checked_add(fee)
            .unwrap()
            .checked_add(Amount::from_bits(50))
            .unwrap();
        let mut state = LedgerState::new();
        let sender = pocket(&mut state, &[0x11; 32], sender_balance);
        let recipient = pocket(&mut state, &[0x22; 32], recipient_balance);
        let preimage = [0x55; 32];
        let hashlock = Hash32(xcr_crypto::sha256(&preimage));
        let expiry = ctx.now_unix + 600;
        let salt = [0x99; 16];
        let (sender_addr, sender_pubkey, escrow_id, signature_bytes) = sign_htlc_lock(
            &chain,
            &[0x11; 32],
            &recipient,
            amount,
            fee,
            &hashlock,
            expiry,
            salt,
        );
        assert_eq!(sender_addr, sender);
        let lock_req = NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            fee,
            hashlock,
            expiry_unix: expiry,
            salt,
            signature_bytes,
        };
        let Outcome::Write(locked) = lock(&chain, &lock_req, &state, &ctx) else {
            panic!("HTLC lock must succeed");
        };
        for rec in locked.records {
            state.apply_in_memory(rec, true);
        }
        OpenHtlc {
            state,
            ctx,
            escrow_id,
            preimage,
            sender,
            recipient,
        }
    }

    fn rejected_message(outcome: Outcome) -> String {
        match outcome {
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            }) => message,
            other => panic!("expected a rejected receipt, got {other:?}"),
        }
    }

    #[test]
    fn claim_rejects_a_recipient_credit_that_would_overflow() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u64::MAX - 99);
        let open = open_htlc(recipient_balance, amount);
        assert!(recipient_balance.checked_add(amount).is_none());
        let req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        assert_eq!(
            rejected_message(claim(&req, &open.state, &open.ctx)),
            "rejected: HTLC claim does not fit in the recipient balance"
        );
        assert_eq!(balance(&open.state, &open.recipient), recipient_balance);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(
            open.state.locked_contracts_total_bits,
            u128::from(amount.bits())
        );
    }

    #[test]
    fn claim_pays_when_the_recipient_credit_fits_exactly() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u64::MAX - amount.bits());
        let mut open = open_htlc(recipient_balance, amount);
        let req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let Outcome::Write(change) = claim(&req, &open.state, &open.ctx) else {
            panic!("a credit that lands on the maximum must be accepted");
        };
        for rec in change.records {
            open.state.apply_in_memory(rec, true);
        }
        assert_eq!(
            balance(&open.state, &open.recipient),
            Amount::from_bits(u64::MAX)
        );
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 1);
        assert_eq!(open.state.locked_contracts_total_bits, 0);
    }

    #[test]
    fn refund_rejects_a_sender_credit_that_would_overflow() {
        let amount = Amount::from_bits(100);
        let mut open = open_htlc(Amount::from_bits(1_000), amount);
        let topped = Amount::from_bits(u64::MAX - amount.bits() + 1);
        pocket(&mut open.state, &[0x11; 32], topped);
        let mut later = open.ctx;
        later.now_unix += 601;
        let req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        assert_eq!(
            rejected_message(refund(&req, &open.state, &later)),
            "rejected: HTLC refund does not fit in the sender balance"
        );
        assert_eq!(balance(&open.state, &open.sender), topped);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(
            open.state.locked_contracts_total_bits,
            u128::from(amount.bits())
        );
    }

    #[test]
    fn a_later_htlc_settlement_does_not_pay_again() {
        let amount = Amount::from_credits(10).unwrap();
        let mut open = open_htlc(Amount::from_credits(100).unwrap(), amount);
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let refund_req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        let mut later = open.ctx;
        later.now_unix += 601;
        let Outcome::Write(claim_change) = claim(&claim_req, &open.state, &open.ctx) else {
            panic!("claim of an open escrow must write");
        };
        let Outcome::Write(refund_change) = refund(&refund_req, &open.state, &later) else {
            panic!("refund of an open escrow must write");
        };
        let sender_locked = balance(&open.state, &open.sender);
        let recipient_before = balance(&open.state, &open.recipient);

        for rec in claim_change.records {
            open.state.apply_in_memory(rec, true);
        }
        for rec in refund_change.records {
            open.state.apply_in_memory(rec, true);
        }
        assert_eq!(
            balance(&open.state, &open.sender),
            sender_locked,
            "a refund record must not pay an escrow that was already claimed"
        );
        assert_eq!(
            balance(&open.state, &open.recipient),
            recipient_before.checked_add(amount).unwrap()
        );
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 1);

        let mut open = open_htlc(Amount::from_credits(100).unwrap(), amount);
        let claim_req = NodeRpcRequest::ClaimHtlc {
            escrow_id: open.escrow_id,
            preimage: open.preimage,
        };
        let refund_req = NodeRpcRequest::RefundHtlc {
            escrow_id: open.escrow_id,
        };
        let mut later = open.ctx;
        later.now_unix += 601;
        let Outcome::Write(claim_change) = claim(&claim_req, &open.state, &open.ctx) else {
            panic!("claim of an open escrow must write");
        };
        let Outcome::Write(refund_change) = refund(&refund_req, &open.state, &later) else {
            panic!("refund of an open escrow must write");
        };
        let sender_locked = balance(&open.state, &open.sender);
        let recipient_before = balance(&open.state, &open.recipient);
        for rec in refund_change.records {
            open.state.apply_in_memory(rec, true);
        }
        for rec in claim_change.records {
            open.state.apply_in_memory(rec, true);
        }
        assert_eq!(
            balance(&open.state, &open.sender),
            sender_locked.checked_add(amount).unwrap()
        );
        assert_eq!(
            balance(&open.state, &open.recipient),
            recipient_before,
            "a claim record must not pay an escrow that was already refunded"
        );
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 2);
    }

    #[test]
    fn a_truncated_htlc_credit_is_refused_and_not_burned() {
        let amount = Amount::from_bits(100);
        let recipient_balance = Amount::from_bits(u64::MAX - 50);
        let mut open = open_htlc(recipient_balance, amount);
        assert_eq!(
            recipient_balance.saturating_add(amount),
            Amount::from_bits(u64::MAX)
        );
        let mut htlc = open.state.htlcs[&open.escrow_id].clone();
        htlc.status = 1;
        htlc.revealed_preimage = Some(open.preimage);
        let burned = open.state.total_burned;
        let locked_bits = open.state.locked_contracts_total_bits;
        open.state.apply_in_memory(
            WalRecord::UpsertHtlc {
                htlc,
                account_updates: vec![(open.recipient, Amount::from_bits(u64::MAX))],
                fee_burned: Amount::from_bits(7),
            },
            true,
        );
        assert_eq!(balance(&open.state, &open.recipient), recipient_balance);
        assert_eq!(open.state.htlcs[&open.escrow_id].status, 0);
        assert_eq!(open.state.total_burned, burned);
        assert_eq!(open.state.locked_contracts_total_bits, locked_bits);
    }
}
