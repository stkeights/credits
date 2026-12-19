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

//! On-chain names: register, transfer, release and resolve an `@name.xcr` handle.
//!
//! Handle fees are split by [`charge_split`], so on a network with a supply floor they burn
//! nothing when charged and the seal takes the burn (`docs/CLAIMS.md`, CLAIM-SAFE-16).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use xcr_contracts::handles::{
    format_xcr_handle, handle_register_digest, handle_release_digest, handle_transfer_digest,
    normalize_xcr_handle, registration_fee_for_handle_at_epoch, verify_handle_sig_in,
};
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_state::{LedgerState, StoredOnchainHandle, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{
    Change, Ctx, Outcome, charge_split, debit_balance_checked, reject, require_weight_fee,
    unchanged, weight_min_fee,
};

/// `RegisterOrTransferHandle`: registers a free handle to the actor for its registration fee,
/// or moves the actor's handle to another registered Account. One `UpsertHandle` record.
pub fn register_or_transfer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer,
        tx_id,
        normalized_name,
        actor,
        actor_pubkey,
        target_owner,
        stealth_uri,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle update already finalized",
        );
    }
    let Some(clean) = normalize_xcr_handle(normalized_name) else {
        return reject(state, *tx_id, "invalid @name.xcr format");
    };
    if clean != *normalized_name || stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return reject(state, *tx_id, "non-canonical handle payload");
    }

    let (new_owner, new_pubkey) = if !*is_transfer {
        if state.handles.contains_key(&clean) {
            return reject(state, *tx_id, "handle @name.xcr is already registered");
        }
        let eval_epoch = state.seal_clock.map_or(state.latest_epoch.0, |c| c.epoch.0);
        // Note: `state.handles.len()` is O(1) on BTreeMap; callers registering sequentially within
        // the launch Dutch-auction window should account for the current active handle count.
        let req_fee = registration_fee_for_handle_at_epoch(
            &clean,
            eval_epoch,
            ctx.state_hygiene.launch_handle_dutch_epochs,
            state.handles.len(),
        )
        .max(weight_min_fee(req, ctx));
        let expected = handle_register_digest(chain, &clean, actor, stealth_uri, *fee, salt);
        if *fee < req_fee
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
        {
            return reject(
                state,
                *tx_id,
                "invalid handle registration signature or fee",
            );
        }
        (*actor, *actor_pubkey)
    } else {
        let Some(cur_h) = state.handles.get(&clean) else {
            return reject(state, *tx_id, "handle not registered");
        };
        let expected =
            handle_transfer_digest(chain, &clean, actor, target_owner, stealth_uri, *fee, salt);
        if cur_h.owner != *actor
            || require_weight_fee(req, *fee, ctx).is_err()
            || expected != *tx_id
            || !verify_handle_sig_in(state, actor_pubkey, actor, tx_id, signature_bytes)
            || !state.accounts.contains_key(target_owner)
        {
            return reject(state, *tx_id, "invalid handle transfer");
        }
        (*target_owner, state.accounts[target_owner].public_key)
    };

    let new_bal = match debit_balance_checked(state, actor, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let now_epoch = state.latest_epoch.0;
    // Never reset `owner_since_epoch` on transfer (prevents indefinite lease-expiry reset by
    // bouncing handles between throwaway accounts).
    let owner_since_epoch = match state.handles.get(&clean) {
        Some(h) => h.owner_since_epoch,
        None => now_epoch,
    };
    let message = format!(
        "on-chain handle `{}` bound to {}",
        format_xcr_handle(&clean),
        new_owner.short_hex()
    );
    Change::receipt(
        vec![WalRecord::UpsertHandle {
            tx_id: *tx_id,
            handle: StoredOnchainHandle {
                name: clean,
                owner: new_owner,
                owner_pubkey: new_pubkey,
                stealth_uri: stealth_uri.clone(),
                owner_since_epoch,
            },
            account_updates: vec![(*actor, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        message,
    )
}

/// `ReleaseHandle`: the owner gives a handle back to the open namespace, paying at least the
/// base fee. Refused before the rule table turns handle release on. One `ReleaseHandle` record.
pub fn release(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner,
        owner_pubkey,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    if state.spent_nullifiers.contains(tx_id) {
        return unchanged(
            state,
            *tx_id,
            Amount::ZERO,
            "handle release already finalized",
        );
    }
    if !ctx.handle_expiry.is_on() {
        return reject(
            state,
            *tx_id,
            "handle release is not active on this network yet",
        );
    }
    if normalize_xcr_handle(normalized_name).as_deref() != Some(normalized_name.as_str()) {
        return reject(state, *tx_id, "invalid @name.xcr format");
    }
    let Some(held) = state.handles.get(normalized_name) else {
        return reject(state, *tx_id, "handle not registered");
    };
    let expected = handle_release_digest(chain, normalized_name, owner, *fee, salt);
    if held.owner != *owner
        || expected != *tx_id
        || !verify_handle_sig_in(state, owner_pubkey, owner, tx_id, signature_bytes)
    {
        return reject(
            state,
            *tx_id,
            "only the handle's owner can release it: invalid release signature",
        );
    }
    if require_weight_fee(req, *fee, ctx).is_err() {
        return reject(state, *tx_id, "fee below weight-scaled minimum");
    }
    let new_bal = match debit_balance_checked(state, owner, *fee) {
        Ok(b) => b,
        Err(err) => return reject(state, *tx_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    Change::receipt(
        vec![WalRecord::ReleaseHandle {
            tx_id: *tx_id,
            name: normalized_name.clone(),
            account_updates: vec![(*owner, new_bal)],
            fee_burned: fs.burned,
        }],
        Some(fs),
        *tx_id,
        *fee,
        format!(
            "released `{}`: anyone may register it now",
            format_xcr_handle(normalized_name)
        ),
    )
}

/// `ResolveHandle`: who holds a handle, if anyone.
pub fn resolve(req: &NodeRpcRequest, state: &LedgerState) -> Outcome {
    let NodeRpcRequest::ResolveHandle { name } = req else {
        unreachable!("dispatched by request type")
    };
    let Some(clean) = normalize_xcr_handle(name) else {
        return Outcome::Answer(NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: String::new(),
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        });
    };
    Outcome::Answer(match state.handles.get(&clean) {
        Some(h) => NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: h.name.clone(),
            owner: h.owner,
            stealth_uri: h.stealth_uri.clone(),
            owner_since_epoch: h.owner_since_epoch,
        },
        None => NodeRpcResponse::HandleResolution {
            found: false,
            normalized_name: clean,
            owner: Address::default(),
            stealth_uri: String::new(),
            owner_since_epoch: 0,
        },
    })
}
