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

//! End-to-end wiring test for pure post-quantum STARK Proof-of-Reserves (`CLAIM-SAFE-08`):
//! registers live custodian accounts through `xcr-ledger-executor`, builds and round-trips a V3
//! `xcrreserves1_` report and V2 `xcrreserve1_` customer entries, verifies against live ledger
//! state, drains a custodian account through `xcr-ledger-executor` to confirm post-report
//! movement detection, and asserts rejection of every forgery vector.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::BTreeMap;

use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_contracts::account_registration::sign_account_registration;
use xcr_ledger_executor::account_ops::execute_account_rpc;
use xcr_ledger_executor::pq_pool::execute_pq_pool_rpc;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::ownership::prove_account_ownership;
use xcr_sdk::reserves::{
    AssetClaim, Liability, RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX, ReservesEntry,
    ReservesError, ReservesReport, check_entry, commit_liabilities, verify_reserves,
};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note};
use xcr_stark_circuits::pool_tx::{Deposit, build_pool_tx};
use xcr_wal_store::PersistentLedger;

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0))
}

fn register_funded_account(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    fees: &mut i128,
    seed: &[u8; 32],
    grant: Amount,
) -> Address {
    let daily_limit = xcr(100);
    let (address, public_key, signature) =
        sign_account_registration(chain, seed, daily_limit, grant);
    let req = NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit,
        signature,
    };
    let (resp, mutated, _) = execute_account_rpc(
        chain,
        &req,
        ledger,
        &mut BTreeMap::new(),
        fees,
        &rules(),
        NetworkProfile::LocalDevnet,
        None,
        1_800_000_000,
    )
    .unwrap()
    .unwrap();
    assert!(mutated);
    assert!(
        matches!(resp, NodeRpcResponse::AccountInfo { found: true, balance, .. } if balance == grant),
        "unexpected registration response: {resp:?}"
    );
    address
}

/// Mirrors the node's `NodeRpcRequest::GetAccount` handler against `PersistentLedger`.
fn query_account_rpc(ledger: &PersistentLedger, req: &NodeRpcRequest) -> NodeRpcResponse {
    let NodeRpcRequest::GetAccount { address } = req else {
        panic!("expected GetAccount request, got {req:?}");
    };
    match ledger.accounts.get(address) {
        Some(acc) => NodeRpcResponse::AccountInfo {
            found: true,
            balance: acc.state.balance,
            nonce: acc.state.nonce,
            daily_limit: acc.state.daily_limit,
        },
        None => NodeRpcResponse::AccountInfo {
            found: false,
            balance: Amount::ZERO,
            nonce: 0,
            daily_limit: Amount::ZERO,
        },
    }
}

fn balance_via_get_account(ledger: &PersistentLedger, address: &Address) -> Result<Amount, String> {
    match query_account_rpc(ledger, &NodeRpcRequest::GetAccount { address: *address }) {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => Ok(balance),
        NodeRpcResponse::AccountInfo { found: false, .. } => Ok(Amount::ZERO),
        other => Err(format!("unexpected reply {other:?}")),
    }
}

/// Proves CLAIM-SAFE-08.
#[test]
fn pure_pq_stark_proof_of_reserves_verifies_against_live_ledger_and_rejects_forgeries() {
    let dir = std::env::temp_dir().join(format!("xcr_pq_reserves_wiring_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger
        .append(xcr_wal_store::WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(100),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut fees = 0i128;

    // 1. Seed two live custodian accounts through `xcr-ledger-executor` (`25 + 25 = 50 XCR`).
    let hot_seed = [0x41u8; 32];
    let cold_seed = [0x42u8; 32];
    let hot_addr = register_funded_account(&chain, &mut ledger, &mut fees, &hot_seed, xcr(25));
    let cold_addr = register_funded_account(&chain, &mut ledger, &mut fees, &cold_seed, xcr(25));

    let hot_bal = balance_via_get_account(&ledger, &hot_addr).unwrap();
    let cold_bal = balance_via_get_account(&ledger, &cold_addr).unwrap();
    assert_eq!(hot_bal, xcr(25));
    assert_eq!(cold_bal, xcr(25));

    // 2. Commit customer liabilities (total 45.50 XCR <= 50 XCR, padded to 6 entries) and build
    //    the curve-free V3 `xcrreserves1_` report + V2 `xcrreserve1_` customer entries.
    let books = vec![
        Liability {
            customer_id: "alice@example".into(),
            balance: xcr(20),
        },
        Liability {
            customer_id: "bob@example".into(),
            balance: xcr(15),
        },
        Liability {
            customer_id: "carol@example".into(),
            balance: Amount::from_chips(1_050).unwrap(),
        },
    ];
    let set = commit_liabilities("PQ Custodian", 1_800_000_000, &books, 6, [0x71; 32]).unwrap();
    assert_eq!(set.entry_count(), 6);

    let report = ReservesReport::build(
        &chain,
        &set,
        &[(hot_seed, hot_bal), (cold_seed, cold_bal)],
        [0x72; 32],
    )
    .unwrap();

    // Round-trip `xcrreserves1_` text and `xcrreserve1_` entry codes.
    let report_text = report.to_text();
    assert!(report_text.starts_with(RESERVES_REPORT_PREFIX));
    let report_back = ReservesReport::from_text(&report_text).unwrap();
    assert_eq!(report_back, report);
    assert_eq!(report_back.entry_count(), 6);

    let summary = verify_reserves(&chain, &report_back, &mut |addr| {
        balance_via_get_account(&ledger, addr)
    })
    .unwrap();
    assert_eq!(summary.label, "PQ Custodian");
    assert_eq!(summary.entries, 6);
    assert_eq!(summary.asset_total, xcr(50));
    assert_eq!(summary.asset_total_now, xcr(50));
    assert_eq!(summary.addresses, vec![hot_addr, cold_addr]);
    assert_eq!(
        summary.liabilities_root,
        Hash32(report_back.pq_customer_tree_root().unwrap())
    );

    let mut decoded_entries = Vec::new();
    for (entry, expected) in set.entries.iter().zip(&books) {
        let code = entry.to_code();
        assert!(code.starts_with(RESERVES_ENTRY_PREFIX));
        let back = ReservesEntry::from_code(&code).unwrap();
        assert_eq!(&back, entry);
        check_entry(&report_back, &back, &expected.customer_id, expected.balance).unwrap();
        decoded_entries.push(back);
    }

    // 3. Insolvent shortfall (`Short`): custodian cannot prove 55 XCR owed with 50 XCR held.
    let insolvent_books = vec![Liability {
        customer_id: "whale@example".into(),
        balance: xcr(55),
    }];
    let insolvent_set = commit_liabilities(
        "PQ Custodian",
        1_800_000_000,
        &insolvent_books,
        0,
        [0x73; 32],
    )
    .unwrap();
    assert!(matches!(
        ReservesReport::build(
            &chain,
            &insolvent_set,
            &[(hot_seed, hot_bal), (cold_seed, cold_bal)],
            [0x74; 32],
        ),
        Err(ReservesError::Short { assets, liabilities })
            if assets == xcr(50) && liabilities == xcr(55)
    ));

    // 4. Tampered `PqSolvencyProof` (`BadSurplusProof`):
    //    (a) flipped STARK proof byte;
    let mut bad_stark = report_back.clone();
    let tail = bad_stark.surplus_proof.len() - 1;
    bad_stark.surplus_proof[tail] ^= 0x80;
    assert_eq!(
        verify_reserves(&chain, &bad_stark, &mut |addr| {
            balance_via_get_account(&ledger, addr)
        }),
        Err(ReservesError::BadSurplusProof)
    );

    //    (b) spliced customer_tree_root onto another valid STARK proof with honest re-signing.
    let dummy_set = commit_liabilities(
        "PQ Custodian",
        1_800_000_000,
        &[Liability {
            customer_id: "zero@example".into(),
            balance: Amount::ZERO,
        }],
        0,
        [0x75; 32],
    )
    .unwrap();
    let dummy_report =
        ReservesReport::build(&chain, &dummy_set, &[(hot_seed, hot_bal)], [0x76; 32]).unwrap();
    let mut spliced_proof = dummy_report.solvency_proof().unwrap();
    spliced_proof.statement.customer_tree_root = report_back
        .solvency_proof()
        .unwrap()
        .statement
        .customer_tree_root;
    let spliced_root = report_back.pq_customer_tree_root().unwrap();
    let spliced_challenge = ReservesReport::challenge(
        &report_back.label,
        report_back.as_of_unix,
        &spliced_root,
        report_back.entry_count,
        hot_bal,
    );
    let spliced_report = ReservesReport {
        label: report_back.label.clone(),
        as_of_unix: report_back.as_of_unix,
        entry_count: report_back.entry_count,
        assets: vec![AssetClaim {
            address: hot_addr,
            balance: hot_bal,
            ownership_proof: prove_account_ownership(&chain, &hot_seed, &spliced_challenge)
                .unwrap(),
        }],
        surplus_proof: spliced_proof.to_bytes(),
    };
    assert_eq!(
        verify_reserves(&chain, &spliced_report, &mut |addr| {
            balance_via_get_account(&ledger, addr)
        }),
        Err(ReservesError::BadSurplusProof)
    );

    // 5. Tampered Merkle-sum sibling `sum_bits` or index (`EntryNotIncluded`).
    let mut bad_sum = decoded_entries[0].clone();
    bad_sum.siblings[0].sum_bits = bad_sum.siblings[0].sum_bits.wrapping_add(1);
    assert_eq!(
        check_entry(&report_back, &bad_sum, "alice@example", xcr(20)),
        Err(ReservesError::EntryNotIncluded)
    );

    let mut bad_index = decoded_entries[0].clone();
    bad_index.index = report_back.entry_count;
    assert_eq!(
        check_entry(&report_back, &bad_index, "alice@example", xcr(20)),
        Err(ReservesError::EntryNotIncluded)
    );

    let mut swapped_index = decoded_entries[0].clone();
    swapped_index.index = decoded_entries[1].index;
    assert_eq!(
        check_entry(&report_back, &swapped_index, "alice@example", xcr(20)),
        Err(ReservesError::EntryNotIncluded)
    );

    // 6. Wrong customer ID (`EntryForAnotherCustomer`).
    assert_eq!(
        check_entry(&report_back, &decoded_entries[0], "bob@example", xcr(15)),
        Err(ReservesError::EntryForAnotherCustomer)
    );

    // 7. Understated balance (`EntryBalanceTooLow`).
    assert_eq!(
        check_entry(&report_back, &decoded_entries[0], "alice@example", xcr(21)),
        Err(ReservesError::EntryBalanceTooLow {
            counted: xcr(20),
            expected: xcr(21),
        })
    );

    // 8. Legacy V2 report bytes (`Malformed`).
    let mut legacy_v2 = report_back.to_bytes();
    legacy_v2[0] = 2;
    assert_eq!(
        ReservesReport::from_bytes(&legacy_v2),
        Err(ReservesError::Malformed)
    );
    let legacy_v2_text = format!(
        "{RESERVES_REPORT_PREFIX}{}",
        xcr_sdk::hex_encode(&legacy_v2)
    );
    assert_eq!(
        ReservesReport::from_text(&legacy_v2_text),
        Err(ReservesError::Malformed)
    );

    // 9. Live post-report balance drain (`BalanceMoved`): drain 10 XCR out of `hot_addr` via a
    //    real `xcr-ledger-executor` `PqPoolTransact` deposit so `hot_addr` drops from 25 -> 15 XCR.
    let mut hot_kp = xcr_sdk::account_keypair(&hot_seed);
    let pool_owner = SpendingKey::from_seed(&[0x77; 32]);
    let drain = u64::try_from(xcr(10).bits()).unwrap();
    let fee = u64::try_from(MIN_BASE_FEE_BITS.saturating_mul(256)).unwrap();
    let note_out =
        create_note(&pool_owner.tagged_address(), drain - fee, b"", &[0x78; 32]).unwrap();
    let deposit = Deposit {
        from: hot_addr,
        amount: drain,
        public_key: hot_kp.public_key(),
        signature: Vec::new(),
    };
    let mut drain_tx = build_pool_tx(
        &chain,
        NoteTree::new().root(),
        &[],
        &[note_out],
        fee,
        Some(deposit),
        None,
        [0x79; 32],
    )
    .unwrap();
    let sig = xcr_sdk::sign_self_contained(&mut hot_kp, drain_tx.tx_id(&chain).as_bytes());
    drain_tx.deposit.as_mut().unwrap().signature = sig;

    let (drain_resp, mutated) = execute_pq_pool_rpc(
        &chain,
        &NodeRpcRequest::PqPoolTransact {
            tx_bytes: drain_tx.to_bytes(),
        },
        &mut ledger,
        &mut fees,
        &rules(),
    )
    .unwrap()
    .unwrap();
    assert!(mutated);
    assert!(
        matches!(
            drain_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "unexpected drain receipt: {drain_resp:?}"
    );
    assert_eq!(
        balance_via_get_account(&ledger, &hot_addr).unwrap(),
        xcr(15)
    );

    assert_eq!(
        verify_reserves(&chain, &report_back, &mut |addr| {
            balance_via_get_account(&ledger, addr)
        }),
        Err(ReservesError::BalanceMoved {
            address: hot_addr,
            counted: xcr(25),
            now: xcr(15),
        })
    );

    let _ = std::fs::remove_dir_all(&dir);
}
