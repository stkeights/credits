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

//! **Creating and crediting Accounts** as contract operations (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! Two requests change an Account from outside it: [`NodeRpcRequest::RegisterAccount`] creates
//! one ([`register`]), and [`NodeRpcRequest::ClaimStealthUtxo`] moves a stealth output into one,
//! creating it if need be ([`claim_stealth`]). Both are contract operations: a node holds them,
//! a seal lists them, and every node runs them at that seal in the seal's order. So every node
//! agrees which Accounts exist and what each holds at each seal. An Account's balance then
//! changes in two ways only: at a seal, and by the Account's own payments, which its owner signs
//! one after another.
//!
//! A registration is signed by the Account's own key over the address, the daily limit, the
//! starting grant and the network (`xcr_contracts::account_registration`). Nobody can open a
//! Account for someone else's key or choose its limit for them. An Account opened while being
//! credited (a stealth claim, a held payment, a drop, a cheque) is opened by its owner's own
//! signed claim and gets the protocol's [`DEFAULT_ACCOUNT_DAILY_LIMIT`].
//!
//! Both take one input that is not in [`Ctx`], so the node calls them directly rather than
//! through [`crate::execute`]: a registration needs the network (for the starting grant), and
//! a claim at a seal needs how much of the output that seal reserved for it.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_consensus::NetworkProfile;
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::{
    MAX_SEALED_STEALTH_MEMO_BYTES, StealthClaim, StealthOutput, domain_hash, verify_stealth_claim,
};
use xcr_primitives::{AccountState, Amount, ChainDomain, DEFAULT_ACCOUNT_DAILY_LIMIT};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::staged_ledger::auto_onboard_account;
use crate::{Change, Ctx, Outcome, Reply, charge_split};

/// The most a new test-network account may start with, in whole XCR.
pub const MAX_TESTNET_STARTING_GRANT_XCR: u128 = 25;

/// The starting balance a node grants a newly registered account.
///
/// A registration asks for a starting balance, but that request comes from the
/// wallet and must never be trusted: an uncapped grant lets anyone create money.
/// Mainnet accounts always start empty and earn or receive every unit. Test
/// networks allow a small faucet grant, capped at
/// [`MAX_TESTNET_STARTING_GRANT_XCR`].
pub fn capped_starting_grant(network: NetworkProfile, requested: Amount) -> Amount {
    if network == NetworkProfile::Mainnet {
        Amount::ZERO
    } else {
        requested.min(Amount::from_credits(MAX_TESTNET_STARTING_GRANT_XCR).unwrap_or(Amount::ZERO))
    }
}

fn error(msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::Error(msg.to_owned()))
}

/// Runs a [`NodeRpcRequest::RegisterAccount`] on `network`: creates the Account of the signing
/// key if it does not exist, and answers with the Account as it then stands. Asking for a
/// Account that exists changes nothing. It is the one operation that makes money (a test
/// network's capped starting grant, none on Mainnet), and it charges no fee.
pub fn register(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    network: NetworkProfile,
) -> Outcome {
    let NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner,
        daily_limit,
        signature,
    } = req
    else {
        return error("not a Pocket registration");
    };
    let (address, public_key) = (*address, *public_key);
    if !xcr_contracts::account_registration::verify_account_registration(
        chain,
        &address,
        &public_key,
        *daily_limit,
        *grant_from_miner,
        signature,
    ) {
        return error(
            "a Pocket is opened only by its own key: the registration signature does not verify",
        );
    }
    // The registration signature above is checked statelessly (the key must hash to the
    // address). An address that has changed its key keeps refusing its first key here.
    if !may_act(state, &address, &public_key) {
        return error("address/pubkey mismatch");
    }
    if ctx.hybrid_accounts_only && !public_key.scheme.is_quantum_safe_account() {
        // D1: every mainnet account is quantum-safe from genesis.
        return error(
            "mainnet accounts must use hybrid Schnorr + ML-DSA-65 or hybrid multisig keys",
        );
    }
    if let Some(held) = state.accounts.get(&address) {
        return Outcome::Answer(NodeRpcResponse::AccountInfo {
            found: true,
            balance: held.state.balance,
            nonce: held.state.nonce,
            daily_limit: held.state.daily_limit,
        });
    }
    // An address with an archived account isn't new: it gets no second starting grant, and
    // the ledger starts it at its archived nonce floor.
    let grant = if state.is_archived(&address) {
        Amount::ZERO
    } else {
        capped_starting_grant(network, *grant_from_miner)
    };
    if network == NetworkProfile::Mainnet
        && ctx.state_hygiene.empty_account_archival_epochs > 0
        && grant.is_zero()
    {
        return error(
            "empty Pocket registration is disabled on Mainnet; fund the address via a stealth claim, held payment, cheque, drop, or mining payout",
        );
    }
    let mut account = AccountState::new(grant, *daily_limit);
    account.current_day = ctx.now_unix / 86_400;
    account.touch(state.seal_clock().map_or(state.latest_epoch, |c| c.epoch));
    let nonce = match state.archived_stubs.get(&address) {
        Some(stub) if account.nonce < stub.nonce_floor => stub.nonce_floor,
        _ => account.nonce,
    };
    let reply = Reply::AccountInfo {
        balance: account.balance,
        nonce,
        daily_limit: account.daily_limit,
    };
    Outcome::Write(Change {
        records: vec![WalRecord::UpsertAccount {
            address,
            public_key,
            state: account,
        }],
        fees: Vec::new(),
        reply,
    })
}

fn claim_refused(state: &LedgerState, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::StealthClaimReceipt {
        accepted: false,
        claimed_amount: Amount::ZERO,
        fee_burned: Amount::ZERO,
        new_account_balance: Amount::ZERO,
        new_state_root: state.state_merkle_root(),
        message: format!("rejected: {msg}"),
    })
}

/// Validates a [`NodeRpcRequest::AnnounceStealthOutputV3`] payload (canonical V3 unlinkable
/// [`StealthOutput`] encoding and sealed memo size bound) and returns
/// [`NodeRpcResponse::AckStealthAnnounce`] when well-formed.
pub fn announce_stealth_v3(req: &NodeRpcRequest) -> Outcome {
    let NodeRpcRequest::AnnounceStealthOutputV3 {
        output_bytes,
        encrypted_memo,
    } = req
    else {
        return error("not a V3 stealth announcement");
    };
    if encrypted_memo.len() > MAX_SEALED_STEALTH_MEMO_BYTES {
        return error("rejected: stealth memo exceeds maximum length");
    }
    if StealthOutput::from_bytes(output_bytes).is_none() {
        return error("rejected: invalid V3 stealth output encoding");
    }
    Outcome::Answer(NodeRpcResponse::AckStealthAnnounce)
}

/// Runs a [`NodeRpcRequest::ClaimStealthUtxo`] or [`NodeRpcRequest::ClaimStealthUtxoV3`]: moves
/// the stealth output into the claimant's Account, less the base fee, if the claim proves ownership
/// of the output.
///
/// `take` is how much of the output to claim: `None` for all this ledger holds (used only to
/// check a claim before it is sent on), and at a seal the amount the seal reserved. An instant
/// payment into the output may have reached this node and not another, so the two hold
/// different amounts when the seal runs; claiming exactly the reserved amount, and leaving
/// the rest in the output for a later claim ([`WalRecord::KeepStealthRemainder`]), gives the
/// same result on both. A claim that writes no remainder record empties the output, and the
/// node then forgets the output's announcement.
pub fn claim_stealth(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    take: Option<Amount>,
) -> Outcome {
    let (one_time_address, claimant_account, claimant_pubkey, claim_signature) = match req {
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_account,
            claimant_pubkey,
            spend_pub: _,
            stealth_tweak: _,
            claim_signature,
        } => (
            *one_time_address,
            *claimant_account,
            claimant_pubkey,
            claim_signature.as_slice(),
        ),
        NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address,
            claimant_account,
            claimant_pubkey,
            claim_bytes,
        } => (
            *one_time_address,
            *claimant_account,
            claimant_pubkey,
            claim_bytes.as_slice(),
        ),
        _ => return error("not a stealth claim"),
    };
    if !may_act(state, &claimant_account, claimant_pubkey) {
        return claim_refused(state, "claimant pubkey does not match pocket address");
    }
    if ctx.hybrid_accounts_only && !claimant_pubkey.scheme.is_quantum_safe_account() {
        return claim_refused(
            state,
            "mainnet claimant Pocket must use a quantum-safe hybrid key",
        );
    }
    let base_nullifier = domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[one_time_address.as_bytes()]);
    let utxo_opt = state
        .stealth_utxos
        .get(&one_time_address)
        .copied()
        .filter(|a| !a.is_zero());
    if utxo_opt.is_none() && state.spent_nullifiers.contains(&base_nullifier) {
        return claim_refused(state, "stealth output already claimed");
    }
    let Some(claim) = StealthClaim::from_bytes(claim_signature) else {
        return claim_refused(state, "invalid hybrid stealth ownership proof");
    };
    if !verify_stealth_claim(chain, &one_time_address, &claimant_account, &claim) {
        return claim_refused(state, "invalid hybrid stealth ownership proof");
    }
    let fee = ctx.min_fee;
    let Some(held) = utxo_opt else {
        return claim_refused(state, "unspent stealth output not found");
    };
    let utxo_amt = match take {
        None => held,
        Some(reserved) if !reserved.is_zero() && reserved <= held => reserved,
        Some(_) => {
            return claim_refused(
                state,
                "the seal reserved nothing of this stealth output for this claim; \
                 send the claim again",
            );
        }
    };
    let remainder = held.checked_sub(utxo_amt).unwrap_or(Amount::ZERO);
    let Some(net_credit) = utxo_amt.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return claim_refused(state, "stealth output smaller than base fee");
    };
    let mut wave = 0u64;
    let (claim_nullifier, tx_id) = loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[one_time_address.as_bytes(), &wave.to_le_bytes()],
            )
        };
        if !state.spent_nullifiers.contains(&nf) {
            let tid = if wave == 0 {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V1",
                    &[one_time_address.as_bytes(), claimant_account.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V2",
                    &[
                        one_time_address.as_bytes(),
                        claimant_account.as_bytes(),
                        &wave.to_le_bytes(),
                    ],
                )
            };
            break (nf, tid);
        }
        wave += 1;
        if wave > 1024 {
            return claim_refused(state, "stealth output already claimed");
        }
    };
    let mut records = Vec::with_capacity(4);
    let mut next_state = match state.accounts.get(&claimant_account) {
        Some(held) => held.state.clone(),
        None => {
            let (mut st, clear_rec) = match auto_onboard_account(
                state,
                &claimant_account,
                Amount::ZERO,
                DEFAULT_ACCOUNT_DAILY_LIMIT,
            ) {
                Ok(v) => v,
                Err(e) => return claim_refused(state, e),
            };
            st.current_day = ctx.now_unix / 86_400;
            records.push(WalRecord::UpsertAccount {
                address: claimant_account,
                public_key: *claimant_pubkey,
                state: st.clone(),
            });
            records.extend(clear_rec);
            st
        }
    };
    if next_state.credit(net_credit).is_err() {
        return claim_refused(state, "claimant Pocket balance overflow");
    }
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    records.push(WalRecord::ClaimStealthUtxo {
        tx_id,
        one_time_address,
        claimant_account,
        new_account_balance: next_state.balance,
        fee_burned: fs.burned,
        claim_nullifier,
    });
    if !remainder.is_zero() {
        // The claim record empties the output; what the seal did not reserve goes back.
        records.push(WalRecord::KeepStealthRemainder {
            one_time_address,
            amount: remainder,
        });
    }
    Outcome::Write(Change {
        records,
        fees: vec![fs],
        reply: Reply::StealthClaim {
            claimed_amount: net_credit,
            fee_burned: fs.burned,
            new_account_balance: next_state.balance,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::RuleSchedule;
    use xcr_contracts::account_registration::sign_account_registration;
    use xcr_primitives::EpochId;

    #[test]
    fn mainnet_refuses_standalone_empty_account_registration_while_devnet_opens_account() {
        let seed = [0x42; 32];
        let limit = Amount::from_credits(20).unwrap();

        // Mainnet refuses standalone empty Account creation when state hygiene is active.
        let main_chain = NetworkProfile::Mainnet.chain_domain();
        let main_schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let main_ctx = Ctx::new(main_schedule.rules_at(EpochId(0)), 1_900_000_000);
        let (main_addr, main_pk, main_sig) =
            sign_account_registration(&main_chain, &seed, limit, Amount::ZERO);
        let main_req = NodeRpcRequest::RegisterAccount {
            address: main_addr,
            public_key: main_pk,
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: main_sig,
        };
        let mut main_state = LedgerState::new();
        let refused = register(
            &main_chain,
            &main_req,
            &main_state,
            &main_ctx,
            NetworkProfile::Mainnet,
        );
        assert!(
            matches!(
                &refused,
                Outcome::Answer(NodeRpcResponse::Error(msg))
                    if msg.contains("empty Pocket registration is disabled on Mainnet")
            ),
            "unexpected Mainnet outcome: {refused:?}"
        );

        // Once the Account already exists in hot state, Mainnet answers idempotently with AccountInfo.
        let funded_balance = Amount::from_credits(5).unwrap();
        main_state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: main_addr,
                public_key: main_pk,
                state: AccountState::new(funded_balance, limit),
            },
            true,
        );
        let existing = register(
            &main_chain,
            &main_req,
            &main_state,
            &main_ctx,
            NetworkProfile::Mainnet,
        );
        assert!(matches!(
            existing,
            Outcome::Answer(NodeRpcResponse::AccountInfo {
                found: true,
                balance,
                ..
            }) if balance == funded_balance
        ));

        // LocalDevnet continues opening an Account via RegisterAccount.
        let dev_chain = NetworkProfile::LocalDevnet.chain_domain();
        let dev_schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let dev_ctx = Ctx::new(dev_schedule.rules_at(EpochId(0)), 1_900_000_000);
        let grant = Amount::from_credits(10).unwrap();
        let (dev_addr, dev_pk, dev_sig) =
            sign_account_registration(&dev_chain, &seed, limit, grant);
        let dev_req = NodeRpcRequest::RegisterAccount {
            address: dev_addr,
            public_key: dev_pk,
            grant_from_miner: grant,
            daily_limit: limit,
            signature: dev_sig,
        };
        let dev_out = register(
            &dev_chain,
            &dev_req,
            &LedgerState::new(),
            &dev_ctx,
            NetworkProfile::LocalDevnet,
        );
        assert!(
            matches!(
                dev_out,
                Outcome::Write(Change {
                    reply: Reply::AccountInfo { balance, daily_limit, .. },
                    ..
                }) if balance == grant && daily_limit == limit
            ),
            "unexpected LocalDevnet outcome: {dev_out:?}"
        );
    }
}
