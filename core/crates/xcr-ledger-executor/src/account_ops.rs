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

//! **Creating and crediting Accounts**: the node's side of `xcr_state_transition::account_ops`, which has
//! the rules (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! The rules decide what a registration or a stealth claim writes. The node adds what is its
//! own: how much of a stealth output the seal reserved for a claim, and the announcement of an
//! output a claim empties.

use std::collections::BTreeMap;
use std::io;
use xcr_primitives::ChainDomain;

use xcr_consensus::{NetworkProfile, ProtocolRules};
use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount};
use xcr_wal_store::{PersistentLedger, WalRecord};

use crate::StealthAnnouncement;
use crate::pq_pool::PoolRpcOutcome;

#[cfg(test)]
use xcr_crypto::PublicKey;
#[cfg(test)]
use xcr_p2p::NodeRpcResponse;

/// Runs `req` if it creates or credits an Account; `None` if it is some other request.
#[allow(clippy::too_many_arguments)]
pub fn execute_account_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i128,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
    now_unix: u64,
) -> io::Result<Option<PoolRpcOutcome>> {
    // `RB1-CRIT-04`: Promote any cold-evicted accounts referenced by `req` BEFORE evaluating
    // `RegisterAccount` / `SponsoredRegisterAccount` / `ClaimStealthUtxo*` so registration NEVER
    // mistakes a cold-evicted account for absent and wipes its balance!
    let _ = crate::executor::promote_cold_accounts_for_rpc(chain, ledger, req)?;
    let ctx = xcr_state_transition::Ctx::new(rules_now, now_unix);
    match req {
        NodeRpcRequest::RegisterAccount {
            grant_from_miner, ..
        } => {
            // A test network's capped starting grant is the one operation that mints balance;
            // on Mainnet (or when `grant_from_miner == 0`) enforce conservation too (`13 M-05`).
            if network == NetworkProfile::Mainnet || grant_from_miner.is_zero() {
                let (mut resp, mutated) =
                    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
                        let outcome = xcr_state_transition::account_ops::register(
                            chain, req, ledger, &ctx, network,
                        );
                        crate::contracts::commit_outcome_into_wal(
                            ledger,
                            unsettled_fee_bits,
                            outcome,
                        )
                    })?;
                crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
                return Ok(Some((resp, mutated, Vec::new())));
            }
            let outcome =
                xcr_state_transition::account_ops::register(chain, req, ledger, &ctx, network);
            let (resp, mutated) =
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
            Ok(Some((resp, mutated, Vec::new())))
        }
        NodeRpcRequest::SponsoredRegisterAccount {
            grant_from_miner, ..
        } => {
            // IFR-06: Sponsor pays the weight-scaled registration fee via `SponsoredFeeVoucherWire`.
            // Enforce release-mode monetary conservation whenever `grant_from_miner == 0` or on Mainnet.
            if network == NetworkProfile::Mainnet || grant_from_miner.is_zero() {
                let (mut resp, mutated) =
                    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
                        let outcome =
                            xcr_state_transition::account_ops::execute_sponsored_register_account(
                                chain, req, ledger, &ctx, network,
                            );
                        crate::contracts::commit_outcome_into_wal(
                            ledger,
                            unsettled_fee_bits,
                            outcome,
                        )
                    })?;
                crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
                return Ok(Some((resp, mutated, Vec::new())));
            }
            let outcome = xcr_state_transition::account_ops::execute_sponsored_register_account(
                chain, req, ledger, &ctx, network,
            );
            let (resp, mutated) =
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)?;
            Ok(Some((resp, mutated, Vec::new())))
        }
        NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address, ..
        } if reserved_stealth.is_none() => {
            // Route standard unreserved V3 stealth claims directly through
            // `xcr_state_transition::tx_driver::execute_contract_op_into_wal`.
            let (resp, mutated) = crate::contracts::execute_contract_op_conserving(
                chain,
                req,
                ledger,
                unsettled_fee_bits,
                rules_now,
                now_unix,
            )?;
            if mutated
                && !ledger.engine().has_open_stage()
                && !ledger.stealth_utxos.contains_key(one_time_address)
            {
                stealth_announcements.remove(one_time_address);
            }
            Ok(Some((resp, mutated, Vec::new())))
        }
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        }
        | NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address, ..
        } => {
            // Peek (never remove!) the seal-reserved amount before validation (`13 H-10`): a
            // forged or invalid claim MUST NOT evict the reservation needed by the genuine owner's
            // claim in the same seal.
            let take = reserved_stealth.as_deref().map(|reserved| {
                reserved
                    .get(one_time_address)
                    .copied()
                    .unwrap_or(Amount::ZERO)
            });
            let outcome =
                xcr_state_transition::account_ops::claim_stealth(chain, req, ledger, &ctx, take);
            let empties = matches!(&outcome, xcr_state_transition::Outcome::Write(change)
                if !change.records.iter().any(|r| matches!(r, WalRecord::KeepStealthRemainder { .. })));
            let (mut resp, mutated) =
                crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
                    crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
                })?;
            crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
            if mutated && !ledger.engine().has_open_stage() {
                if let Some(reserved) = reserved_stealth {
                    reserved.remove(one_time_address);
                }
                if empties {
                    stealth_announcements.remove(one_time_address);
                }
            }
            Ok(Some((resp, mutated, Vec::new())))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(name: &str) -> PersistentLedger {
        let dir =
            std::env::temp_dir().join(format!("xcr_account_ops_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        PersistentLedger::open(dir.join("ledger.wal")).unwrap()
    }

    fn register(
        ledger: &mut PersistentLedger,
        address: Address,
        public_key: PublicKey,
        daily_limit: Amount,
        signature: Vec<u8>,
    ) -> NodeRpcResponse {
        let req = NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit,
            signature,
        };
        let mut fees = 0;
        execute_account_rpc(
            &crate::test_chain(),
            &req,
            ledger,
            &mut BTreeMap::new(),
            &mut fees,
            &crate::test_genesis_rules(),
            NetworkProfile::LocalDevnet,
            None,
            0,
        )
        .unwrap()
        .unwrap()
        .0
    }

    #[test]
    fn nobody_but_the_accounts_own_key_can_open_it_or_choose_its_limit() {
        use xcr_contracts::account_registration::sign_account_registration;
        let mut ledger = ledger("third_party");
        let chain = crate::test_chain();
        let victim = [0x61; 32];
        let attacker = [0x62; 32];
        let victim_kp = xcr_contracts::keys::account_keypair(&victim);
        let tiny = Amount::from_bits(1);

        // A third party presents the victim's address and key with its own signature.
        let (_, _, attacker_sig) = sign_account_registration(&chain, &attacker, tiny, Amount::ZERO);
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            attacker_sig,
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // With no signature at all.
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            Vec::new(),
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // Replaying the owner's own registration with another limit.
        let limit = Amount::from_credits(40).unwrap();
        let (address, public_key, sig) =
            sign_account_registration(&chain, &victim, limit, Amount::ZERO);
        let resp = register(&mut ledger, address, public_key, tiny, sig.clone());
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        assert!(!ledger.accounts.contains_key(&address));

        // The owner's own registration opens it with the limit the owner signed.
        let resp = register(&mut ledger, address, public_key, limit, sig);
        assert!(
            matches!(resp, NodeRpcResponse::AccountInfo { found: true, daily_limit, .. } if daily_limit == limit),
            "{resp:?}"
        );
        assert_eq!(ledger.accounts[&address].state.daily_limit, limit);
    }

    #[test]
    fn ifr06_zero_xcr_user_registers_account_and_handle_via_sponsor_voucher() {
        use xcr_contracts::account_registration::sign_account_registration;
        use xcr_contracts::handles::handle_register_digest;
        use xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire;

        let mut ledger = ledger("ifr06_sponsored_onboarding");
        let chain = crate::test_chain();
        let rules = crate::test_genesis_rules();
        let now_unix = 1_800_000_000u64;

        // Seed sponsor with 100 XCR; beneficiary has 0 XCR and does not exist yet.
        let mut sponsor_kp = xcr_contracts::keys::account_keypair(&[0x71; 32]);
        let sponsor_addr = sponsor_kp.address();
        let sponsor_start = Amount::from_credits(100).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_primitives::EpochId(1),
                minted_emission: sponsor_start,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertAccount {
                address: sponsor_addr,
                public_key: sponsor_kp.public_key(),
                state: xcr_primitives::AccountState::new(sponsor_start, sponsor_start),
            })
            .unwrap();

        let beneficiary_seed = [0x72; 32];
        let mut beneficiary_kp = xcr_contracts::keys::account_keypair(&beneficiary_seed);
        let limit = Amount::from_credits(25).unwrap();
        let (ben_addr, ben_pk, reg_sig) =
            sign_account_registration(&chain, &beneficiary_seed, limit, Amount::ZERO);
        assert!(!ledger.accounts.contains_key(&ben_addr));

        // 1. Tag 221: SponsoredRegisterAccount paid by sponsor's voucher.
        let voucher_acct = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            ben_addr,
            Amount::from_credits(5).unwrap().bits(),
            now_unix + 3_600,
            [0x11; 16],
        )
        .expect("sign account sponsor voucher");
        let sponsor_voucher_bytes = voucher_acct.try_encode().expect("encode sponsor voucher");

        let reg_req = NodeRpcRequest::SponsoredRegisterAccount {
            address: ben_addr,
            public_key: ben_pk,
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: reg_sig,
            sponsor_voucher_bytes,
        };
        let mut fees = 0i128;
        let before_supply = crate::conserved_bits(&ledger, fees).unwrap();
        let (resp, mutated, _) = execute_account_rpc(
            &chain,
            &reg_req,
            &mut ledger,
            &mut BTreeMap::new(),
            &mut fees,
            &rules,
            NetworkProfile::Mainnet,
            None,
            now_unix,
        )
        .expect("sponsored register io")
        .expect("handled by account_ops");
        assert!(mutated);
        assert!(
            matches!(
                resp,
                NodeRpcResponse::AccountInfo {
                    found: true,
                    balance,
                    daily_limit,
                    ..
                } if balance.is_zero() && daily_limit == limit
            ),
            "expected AccountInfo for 0-XCR beneficiary, got {resp:?}"
        );
        assert_eq!(ledger.accounts[&ben_addr].state.balance, Amount::ZERO);
        assert!(
            ledger.accounts[&sponsor_addr].state.balance < sponsor_start,
            "sponsor must have paid the registration fee"
        );
        assert_eq!(crate::conserved_bits(&ledger, fees), Some(before_supply));

        // 2. Tag 222: SponsoredRegisterOrTransferHandle for the 0-XCR user paid by a second voucher.
        let handle_name = "alice_sponsored".to_owned();
        let handle_fee = Amount::from_credits(2).unwrap();
        let salt = [0x22; 16];
        let tx_id = handle_register_digest(&chain, &handle_name, &ben_addr, "", handle_fee, &salt);
        let handle_sig =
            xcr_contracts::keys::sign_self_contained(&mut beneficiary_kp, tx_id.as_bytes());
        let voucher_handle = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            ben_addr,
            handle_fee.bits(),
            now_unix + 3_600,
            [0x33; 16],
        )
        .expect("sign handle sponsor voucher");
        let handle_req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: handle_name.clone(),
            actor: ben_addr,
            actor_pubkey: ben_pk,
            target_owner: ben_addr,
            stealth_uri: String::new(),
            fee: handle_fee,
            salt,
            signature_bytes: handle_sig,
            sponsor_voucher_bytes: voucher_handle.try_encode().expect("encode handle voucher"),
        };
        let sponsor_before_handle = ledger.accounts[&sponsor_addr].state.balance;
        let mut swaps = BTreeMap::new();
        let (handle_resp, handle_mutated) = crate::contracts::execute_contract_rpc_at(
            &chain,
            &handle_req,
            &mut ledger,
            &mut swaps,
            &mut fees,
            &rules,
            now_unix,
        )
        .expect("sponsored handle io");
        assert!(handle_mutated);
        assert!(
            matches!(
                handle_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            ),
            "expected accepted sponsored handle receipt, got {handle_resp:?}"
        );
        assert_eq!(ledger.handles[&handle_name].owner, ben_addr);
        assert_eq!(ledger.accounts[&ben_addr].state.balance, Amount::ZERO);
        assert_eq!(
            ledger.accounts[&sponsor_addr].state.balance,
            sponsor_before_handle.checked_sub(handle_fee).unwrap()
        );
        assert_eq!(crate::conserved_bits(&ledger, fees), Some(before_supply));

        // 3. Replaying the same handle voucher for a different handle MUST fail closed!
        let handle_name2 = "bob_replay_attempt".to_owned();
        let salt2 = [0x44; 16];
        let tx_id2 =
            handle_register_digest(&chain, &handle_name2, &ben_addr, "", handle_fee, &salt2);
        let handle_sig2 =
            xcr_contracts::keys::sign_self_contained(&mut beneficiary_kp, tx_id2.as_bytes());
        let replay_req = NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            is_transfer: false,
            tx_id: tx_id2,
            normalized_name: handle_name2.clone(),
            actor: ben_addr,
            actor_pubkey: ben_pk,
            target_owner: ben_addr,
            stealth_uri: String::new(),
            fee: handle_fee,
            salt: salt2,
            signature_bytes: handle_sig2,
            sponsor_voucher_bytes: voucher_handle.try_encode().expect("encode replay voucher"),
        };
        let (replay_resp, replay_mutated) = crate::contracts::execute_contract_rpc_at(
            &chain,
            &replay_req,
            &mut ledger,
            &mut swaps,
            &mut fees,
            &rules,
            now_unix,
        )
        .expect("replay io");
        assert!(!replay_mutated);
        assert!(
            matches!(
                replay_resp,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            ),
            "replayed sponsor voucher must be refused, got {replay_resp:?}"
        );
        assert!(!ledger.handles.contains_key(&handle_name2));
    }
}
