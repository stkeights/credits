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

//! Regression tests for WAL Audit C-5, C-6, H-1, H-7, Boundary Audit P2.1, P2.6, and
//! `xcr_state_transition::tx_driver` / `xcr_state::wal_engine::WalEngine` execution parity.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[OPERATIONAL-ONLY]`: Regression test suite verifying bit-identical parity between
//!   `xcr-ledger-executor`'s `PersistentLedger` execution and `xcr_state_transition::tx_driver` +
//!   `xcr_state::wal_engine::WalEngine`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use xcr_consensus::NetworkProfile;
use xcr_crypto::{STEALTH_KEM_CT_BYTES, StealthKeypair, derive_stealth_output};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{AccountState, Amount, EpochId, FeeSplit, Hash32};
use xcr_wal_store::{PersistentLedger, WalRecord};

use crate::{
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, STEALTH_OUTPUTS_FILE, STEALTH_RECORD_BYTES,
    StealthAnnouncementLog, add_unsettled_fee, append_stealth_announcement,
    append_stealth_announcement_nosync, append_stealth_announcements_batch, conserved_bits,
    conserving, dry_run_outcome_on_state, is_valid_stealth_announcement,
    rewrite_stealth_announcements_durably, stealth_outputs_since, stealth_outputs_since_bounded,
    stealth_outputs_since_indexed, sync_stealth_announcements_file, try_add_unsettled_fee,
};

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "xcr_ledger_exec_audit_{name}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// WAL Audit C-5 & Boundary Audit P2.6: `unsettled_fee_bits` uses checked `i128` throughout,
/// never truncating or flipping sign when exceeding `i64::MAX`, and delegates conservation checks
/// to `LedgerState::conserved_supply_bits_with_unsettled`.
#[test]
fn unsettled_fee_bits_i128_exceeds_i64_max_without_truncation_or_sign_flip() {
    let dir = scratch_dir("c5_i128_fees");
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let alice = xcr_contracts::keys::account_keypair(&[0xA1; 32]);

    // Credit Alice with more than `2 * i64::MAX` bits so a single fee split exceeds `i64::MAX`.
    let huge_balance_bits: u128 = (i64::MAX as u128) * 4;
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_bits(huge_balance_bits),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                Amount::from_bits(huge_balance_bits),
                Amount::from_bits(huge_balance_bits),
            ),
        })
        .unwrap();

    // A fee whose unburned portion is strictly greater than `i64::MAX` (`(i64::MAX as u128) + 123_456`).
    let over_i64_fee_bits: u128 = (i64::MAX as u128) + 123_456;
    let split = FeeSplit::charged_for_seal(Amount::from_bits(over_i64_fee_bits));
    assert_eq!(split.unburned().bits(), over_i64_fee_bits);
    assert!(split.unburned().bits() > i64::MAX as u128);

    let mut fees: i128 = 0;
    add_unsettled_fee(&mut fees, &split);
    assert_eq!(fees, over_i64_fee_bits as i128);
    assert!(fees > i128::from(i64::MAX));

    // Adding a second > i64::MAX fee stays exact and positive in i128.
    try_add_unsettled_fee(&mut fees, &split).unwrap();
    assert_eq!(fees, (over_i64_fee_bits * 2) as i128);

    // Run a conserving operation that debits `over_i64_fee_bits` from Alice into unsettled fees.
    let mut live_fees: i128 = 0;
    let before = conserved_bits(&ledger, live_fees).unwrap();
    assert_eq!(
        before,
        ledger
            .conserved_supply_bits_with_unsettled(live_fees)
            .unwrap()
    );
    conserving(&mut ledger, &mut live_fees, |l, f| {
        let mut next = l.accounts[&alice.address()].state.clone();
        next.balance = Amount::from_bits(next.balance.bits() - over_i64_fee_bits);
        l.append_nosync(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: next,
        })?;
        try_add_unsettled_fee(f, &split)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(live_fees, over_i64_fee_bits as i128);
    assert_eq!(conserved_bits(&ledger, live_fees), Some(before));

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-5: `conserving` enforces monetary conservation in release AND debug builds,
/// returning `InvalidData` and rolling back both ledger state and `unsettled_fee_bits` without
/// writing any WAL frames when an operation creates or destroys money.
#[test]
fn conserving_rejects_and_rolls_back_non_conserving_operation() {
    let dir = scratch_dir("c5_rollback");
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let alice = xcr_contracts::keys::account_keypair(&[0xB2; 32]);
    let initial = Amount::from_credits(100).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: initial,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(initial, initial),
        })
        .unwrap();

    let root_before = ledger.state_merkle_root();
    let records_before = ledger.record_count();
    let mut fees: i128 = 42;

    // Attempt to inflate Alice's balance by 1 bit without debiting any source.
    let err = conserving(&mut ledger, &mut fees, |l, f| {
        *f += 10;
        let mut bad_state = l.accounts[&alice.address()].state.clone();
        bad_state.balance = Amount::from_bits(bad_state.balance.bits() + 1);
        l.append_nosync(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: bad_state,
        })?;
        Ok(())
    })
    .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("monetary conservation violated"),
        "{err}"
    );
    assert_eq!(fees, 42);
    assert_eq!(ledger.record_count(), records_before);
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.accounts[&alice.address()].state.balance, initial);

    let _ = fs::remove_dir_all(&dir);
}

/// Boundary Audit P2.1: `xcr_ledger_executor::is_valid_stealth_announcement` delegates directly
/// to `xcr_crypto::is_valid_stealth_announcement`.
#[test]
fn stealth_announcement_validation_delegates_to_xcr_crypto() {
    let recipient = StealthKeypair::from_seed(&[0x55; 32]);
    let (out, _) = derive_stealth_output(&recipient.meta_address(), &[0x66; 32]).unwrap();
    assert!(is_valid_stealth_announcement(
        &out.ephemeral_pub,
        &out.kem_ciphertext
    ));
    assert_eq!(
        is_valid_stealth_announcement(&out.ephemeral_pub, &out.kem_ciphertext),
        xcr_crypto::is_valid_stealth_announcement(&out.ephemeral_pub, &out.kem_ciphertext)
    );

    // Reject zero / low-order / non-canonical points and wrong KEM lengths.
    let good_ct = vec![0x11u8; STEALTH_KEM_CT_BYTES];
    assert!(!is_valid_stealth_announcement(&[0u8; 32], &good_ct));
    assert!(!is_valid_stealth_announcement(
        &out.ephemeral_pub,
        &[0u8; 16]
    ));
    let mut high_bit = out.ephemeral_pub;
    high_bit[31] |= 0x80;
    assert!(!is_valid_stealth_announcement(&high_bit, &good_ct));
}

/// WAL Audit H-7: `stealth_outputs_since` and `StealthAnnouncementLog` paginate chronologically
/// past the legacy `32,768`-output truncation cliff with `view_tag` filtering and exact cursor
/// progression (`next_seq`, `total_seq`, `has_more`).
#[test]
fn stealth_outputs_since_paginates_past_32768_cliff_with_view_tag_filter() {
    let dir = scratch_dir("h7_cursor_pagination");
    let recipient = StealthKeypair::from_seed(&[0x77; 32]);
    let (sample_out, _) = derive_stealth_output(&recipient.meta_address(), &[0x88; 32]).unwrap();

    // Write 33,000 records (> 32,768 legacy truncation cliff) using a single durable write,
    // with distinctive view tags so we can test both unfiltered and filtered pagination past 32,768.
    const TOTAL: usize = 33_000;
    let mut raw = Vec::with_capacity(TOTAL * STEALTH_RECORD_BYTES);
    let target_vt: u8 = 0xAB;
    let mut target_seqs_past_cliff = Vec::new();
    for seq in 0..TOTAL {
        let mut addr = [0u8; 32];
        addr[..8].copy_from_slice(&(seq as u64).to_le_bytes());
        addr[31] = 0x01;
        let vt = if seq >= 32_800 && seq % 25 == 0 {
            target_seqs_past_cliff.push(seq as u64);
            target_vt
        } else {
            // Avoid colliding with `target_vt`.
            let v = (seq % 255) as u8;
            if v == target_vt { v ^ 1 } else { v }
        };
        raw.extend_from_slice(&addr);
        raw.extend_from_slice(&sample_out.ephemeral_pub);
        raw.push(vt);
        raw.extend_from_slice(&sample_out.kem_ciphertext);
    }
    xcr_durable_fs::replace_file_durably(&dir.join(STEALTH_OUTPUTS_FILE), &raw).unwrap();

    // 1. Disk-backed O(page) seek directly past 32,768:
    let page1 = stealth_outputs_since(&dir, 32_800, Some(target_vt), 3, |_| true).unwrap();
    assert_eq!(page1.total_seq, TOTAL as u64);
    assert!(page1.has_more);
    assert_eq!(page1.items.len(), 3);
    assert_eq!(
        page1.items.iter().map(|i| i.seq).collect::<Vec<_>>(),
        target_seqs_past_cliff[..3]
    );
    assert_eq!(page1.next_seq, target_seqs_past_cliff[2] + 1);

    // Drain remaining pages using `next_seq` cursor and verify 100% recall with zero duplicates.
    let mut collected: Vec<u64> = page1.items.iter().map(|i| i.seq).collect();
    let mut cursor = page1.next_seq;
    loop {
        let p = stealth_outputs_since(&dir, cursor, Some(target_vt), 3, |_| true).unwrap();
        collected.extend(p.items.iter().map(|i| i.seq));
        cursor = p.next_seq;
        if !p.has_more {
            assert_eq!(p.next_seq, TOTAL as u64);
            break;
        }
    }
    assert_eq!(collected, target_seqs_past_cliff);

    // 2. Unfiltered `max_items` clamping to `MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE` (256) past cliff:
    let clamped = stealth_outputs_since(&dir, 32_700, None, u16::MAX, |_| true).unwrap();
    assert_eq!(clamped.items.len(), MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE);
    assert_eq!(clamped.items[0].seq, 32_700);
    assert_eq!(clamped.items[255].seq, 32_955);
    assert_eq!(clamped.next_seq, 32_956);
    assert!(clamped.has_more);

    // 3. In-memory `StealthAnnouncementLog` loads all 33,000 entries (no 32,768 cap) and matches!
    let log = StealthAnnouncementLog::open_from_dir(&dir).unwrap();
    assert_eq!(log.len(), TOTAL);
    assert_eq!(log.total_seq(), TOTAL as u64);
    let mem_page = log.query_since(32_800, Some(target_vt), 3, |_| true);
    assert_eq!(mem_page, page1);

    // 4. `is_live` filtering skips spent outputs seamlessly:
    let spent_addr = page1.items[0].one_time_address;
    let filtered =
        stealth_outputs_since(&dir, 32_800, Some(target_vt), 2, |a| *a != spent_addr).unwrap();
    assert_eq!(filtered.items.len(), 2);
    assert_eq!(filtered.items[0].seq, target_seqs_past_cliff[1]);
    assert_eq!(filtered.items[1].seq, target_seqs_past_cliff[2]);

    // 5. `max_items == 0` peeks `has_more` & `total_seq` without returning items:
    let peek = stealth_outputs_since(&dir, 32_800, Some(target_vt), 0, |_| true).unwrap();
    assert!(peek.items.is_empty());
    assert!(peek.has_more);
    assert_eq!(peek.next_seq, 32_800);
    assert_eq!(peek.total_seq, TOTAL as u64);

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit H-7 & H-1: `stealth_outputs_v2.bin` propagates errors (non-regular paths / bad
/// announcements), supports single-flush batch writes, and durable rewrites.
#[test]
fn stealth_store_propagates_errors_and_batches_writes() {
    let dir = scratch_dir("h7_errors_and_batch");
    let recipient = StealthKeypair::from_seed(&[0x33; 32]);
    let (o1, _) = derive_stealth_output(&recipient.meta_address(), &[0x34; 32]).unwrap();
    let (o2, _) = derive_stealth_output(&recipient.meta_address(), &[0x35; 32]).unwrap();

    // Invalid announcement returns explicit `InvalidInput` instead of silently succeeding.
    let err = append_stealth_announcement(&dir, &o1.one_time_address, &[0u8; 32], 1, &[0u8; 4])
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(!dir.join(STEALTH_OUTPUTS_FILE).exists());

    // Batch append writes both announcements in one flush and returns first seq = 0.
    let entries = vec![
        (
            o1.one_time_address,
            (o1.ephemeral_pub, o1.view_tag, o1.kem_ciphertext.clone()),
        ),
        (
            o2.one_time_address,
            (o2.ephemeral_pub, o2.view_tag, o2.kem_ciphertext.clone()),
        ),
    ];
    assert_eq!(
        append_stealth_announcements_batch(&dir, &entries).unwrap(),
        Some(0)
    );
    let seq2 = append_stealth_announcement_nosync(
        &dir,
        &o1.one_time_address,
        &o1.ephemeral_pub,
        o1.view_tag,
        &o1.kem_ciphertext,
    )
    .unwrap();
    assert_eq!(seq2, 2);
    sync_stealth_announcements_file(&dir).unwrap();

    // Durable rewrite compacts cleanly to 1 entry.
    rewrite_stealth_announcements_durably(&dir, &entries[..1]).unwrap();
    let page = stealth_outputs_since(&dir, 0, None, 10, |_| true).unwrap();
    assert_eq!(page.total_seq, 1);
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].one_time_address, o1.one_time_address);

    // Non-regular path (directory where `stealth_outputs_v2.bin` goes) is rejected explicitly.
    let bad_dir = scratch_dir("h7_bad_target");
    fs::create_dir(bad_dir.join(STEALTH_OUTPUTS_FILE)).unwrap();
    let err = append_stealth_announcement(
        &bad_dir,
        &o1.one_time_address,
        &o1.ephemeral_pub,
        o1.view_tag,
        &o1.kem_ciphertext,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bad_dir);
}

/// WAL Audit H-7: `dry_run_operation` and `dry_run_outcome_on_state` never mutate live ledger
/// state, `state_merkle_root()`, or disk files (WAL or `stealth_outputs_v2.bin`).
#[test]
fn dry_run_never_mutates_live_state_or_disk() {
    let dir = scratch_dir("h7_dry_run");
    let wal_path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let alice = xcr_contracts::keys::account_keypair(&[0xC1; 32]);
    let bob = xcr_contracts::keys::account_keypair(&[0xC2; 32]);
    let init = Amount::from_credits(100).unwrap();

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(200).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for kp in [&alice, &bob] {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(init, init),
            })
            .unwrap();
    }

    let root_before = ledger.state_merkle_root();
    let wal_len_before = fs::metadata(&wal_path).unwrap().len();
    let records_before = ledger.record_count();

    // 1. Dry-run a conserving estate payout via `dry_run_operation` with `data_dir = Some(&dir)`:
    let recipient = StealthKeypair::from_seed(&[0xC3; 32]);
    let alloc = xcr_contracts::inheritance::build_stealth_legacy_allocation(
        &recipient.meta_address(),
        10_000,
        "dry-run-heir",
        &[0xC4; 32],
    )
    .unwrap();
    let mut anns = BTreeMap::new();
    let (res, emitted) = ledger
        .try_dry_run_operation(|staged| {
            crate::inheritance::distribute_amount_to_legacy_allocations(
                Hash32([0xD1; 32]),
                alice.address(),
                std::slice::from_ref(&alloc),
                vec![(alloc.destination, Amount::from_credits(10).unwrap())],
                staged,
                &mut anns,
                Some(&dir),
            )
        })
        .unwrap();
    assert!(res.is_ok());
    assert!(emitted > 0);
    // Live ledger state and disk files are completely untouched:
    assert_eq!(ledger.state_merkle_root(), root_before);
    assert_eq!(ledger.record_count(), records_before);
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), wal_len_before);
    assert!(
        !dir.join(STEALTH_OUTPUTS_FILE).exists(),
        "dry_run_operation must never write stealth_outputs_v2.bin to disk"
    );

    // 2. Pure in-memory `dry_run_outcome_on_state` using `LedgerUndoLog`:
    let outcome =
        xcr_state_transition::Outcome::Answer(xcr_p2p::NodeRpcResponse::Error("noop".to_owned()));
    let (proj_root, proj_fees, count) =
        dry_run_outcome_on_state(&mut ledger, 99, &outcome).unwrap();
    assert_eq!(proj_root, root_before);
    assert_eq!(proj_fees, 99);
    assert_eq!(count, 0);
    assert_eq!(ledger.state_merkle_root(), root_before);

    let _ = fs::remove_dir_all(&dir);
}

/// Proves bit-identical parity between `xcr-ledger-executor`'s `PersistentLedger` execution
/// (`contracts::execute_contract_rpc_at`) and `xcr_state_transition::tx_driver::execute_contract_op_into_wal`
/// (identical `NodeRpcResponse`, identical `mutated` flag, identical `unsettled_fee_bits`, and
/// bit-identical `state_merkle_root()`), plus exact parity of `dry_run_contract_op_on_state` and
/// `WalEngine`-backed `dry_run_outcome_on_state`.
#[test]
fn persistent_ledger_execution_matches_tx_driver_bit_for_bit() {
    use xcr_contracts::burn_receipts::sign_burn_receipt_with_fee;
    use xcr_contracts::cancellable_sends::{sign_cancellable_send, sign_cancellable_send_cancel};
    use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
    use xcr_state::{WalByteSink, WalEngine};

    struct MemSink(Vec<u8>);
    impl WalByteSink for MemSink {
        type Error = io::Error;
        fn append_bytes(&mut self, bytes: &[u8], _sync_now: bool) -> io::Result<()> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
        fn sync_durably(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let dir = scratch_dir("tx_driver_parity");
    let wal_path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let mut engine = WalEngine::new_empty();
    let mut mem_sink = MemSink(Vec::new());

    let chain = crate::test_chain();
    let rules = crate::test_genesis_rules();
    let t0 = 1_900_000_000u64;
    let alice_seed = [0xD1; 32];
    let bob_seed = [0xD2; 32];
    let alice = xcr_contracts::keys::account_keypair(&alice_seed);
    let bob = xcr_contracts::keys::account_keypair(&bob_seed);
    let init = Amount::from_credits(500).unwrap();

    let seed_records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(1_000).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(init, Amount::from_credits(1_000).unwrap()),
        },
        WalRecord::UpsertAccount {
            address: bob.address(),
            public_key: bob.public_key(),
            state: AccountState::new(init, Amount::from_credits(1_000).unwrap()),
        },
    ];
    ledger.append_batch(seed_records.clone()).unwrap();
    engine
        .validate_and_append_batch(&mut mem_sink, seed_records, true)
        .unwrap();
    assert_eq!(
        ledger.state_merkle_root(),
        engine.state().state_merkle_root()
    );

    let fee = Amount::from_bits(rules.min_base_fee_bits.saturating_mul(32));

    // 1. Mutating BurnWithReceipt
    let burn_amount = Amount::from_credits(12).unwrap();
    let (burner, burner_pubkey, burn_id, burn_sig) = sign_burn_receipt_with_fee(
        &chain,
        &alice_seed,
        None,
        burn_amount.bits(),
        "parity-burn",
        fee,
        [0x11; 16],
    )
    .unwrap();
    let burn_req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: burn_amount.bits(),
        memo: "parity-burn".to_owned(),
        fee,
        salt: [0x11; 16],
        signature_bytes: burn_sig,
    };

    // 2. Mutating CreateCancellableSend
    let cs = sign_cancellable_send(
        &chain,
        &alice_seed,
        &bob.address(),
        Amount::from_credits(25).unwrap(),
        t0 + rules.cancel_window.min_secs.max(600),
        fee,
        [0x22; 16],
    )
    .unwrap();
    let send_id = cs.send_id;
    let create_send_req = NodeRpcRequest::CreateCancellableSend {
        send_id: cs.send_id,
        sender: cs.sender,
        sender_pubkey: cs.sender_pubkey,
        recipient: cs.recipient,
        amount: cs.amount,
        cancel_until_unix: cs.cancel_until_unix,
        fee: cs.fee,
        salt: cs.salt,
        sig: cs.sig,
    };

    // 3. Mutating CancelCancellableSend
    let (cancel_sender, cancel_pk, _, cancel_sig) =
        sign_cancellable_send_cancel(&chain, &alice_seed, &send_id);
    let cancel_send_req = NodeRpcRequest::CancelCancellableSend {
        send_id,
        sender: cancel_sender,
        sender_pubkey: cancel_pk,
        sig: cancel_sig,
    };

    // 4. Read-only query (`GetHtlcs`)
    let query_req = NodeRpcRequest::GetHtlcs;

    // 5. Rejected mutating request (replay of burn with wrong signature)
    let mut bad_burn_req = burn_req.clone();
    if let NodeRpcRequest::BurnWithReceipt {
        ref mut signature_bytes,
        ref mut salt,
        ..
    } = bad_burn_req
    {
        salt[0] ^= 0xFF;
        if let Some(first) = signature_bytes.first_mut() {
            *first ^= 0xAA;
        }
    }

    let requests: [(u64, NodeRpcRequest, bool); 5] = [
        (t0, burn_req, true),
        (t0 + 1, create_send_req, true),
        (t0 + 2, cancel_send_req, true),
        (t0 + 3, query_req, false),
        (t0 + 4, bad_burn_req, false),
    ];

    let mut exec_fees = 0i128;
    let mut driver_fees = 0i128;
    let mut swap_offers = BTreeMap::new();

    for (now_unix, req, expected_mutated) in requests {
        let ctx = xcr_state_transition::Ctx::new(&rules, now_unix);

        // Dry-run via `dry_run_contract_op_on_state` (backed by `tx_driver::execute_contract_op_into_wal`)
        // must match the live post-commit state root and leave `ledger` untouched.
        let root_before = ledger.state_merkle_root();
        let (dry_resp, dry_root, dry_fees, dry_count) =
            crate::dry_run_contract_op_on_state(&chain, &req, &mut ledger, exec_fees, &ctx)
                .unwrap()
                .expect("handled by xcr_state_transition");
        assert_eq!(ledger.state_merkle_root(), root_before);

        // Execute on `PersistentLedger` through `xcr-ledger-executor`
        let (exec_resp, exec_mutated) = crate::contracts::execute_contract_rpc_at(
            &chain,
            &req,
            &mut ledger,
            &mut swap_offers,
            &mut exec_fees,
            &rules,
            now_unix,
        )
        .unwrap();

        // Execute on pure `WalEngine` through `xcr_state_transition::tx_driver`
        let driver_out = crate::tx_driver::execute_contract_op_into_wal(
            &mut engine,
            &mut mem_sink,
            &chain,
            &req,
            &ctx,
            true,
        )
        .unwrap();
        for split in &driver_out.fees {
            try_add_unsettled_fee(&mut driver_fees, split).unwrap();
        }

        // Exact parity assertions:
        assert_eq!(exec_mutated, expected_mutated);
        assert_eq!(driver_out.mutated, expected_mutated);
        assert_eq!(dry_count > 0, expected_mutated);
        assert_eq!(exec_fees, driver_fees);
        assert_eq!(dry_fees, driver_fees);
        assert_eq!(
            ledger.state_merkle_root(),
            engine.state().state_merkle_root(),
            "PersistentLedger and WalEngine state_merkle_root must be bit-identical"
        );
        assert_eq!(dry_root, engine.state().state_merkle_root());
        assert_eq!(
            format!("{exec_resp:?}"),
            format!("{:?}", driver_out.response),
            "NodeRpcResponse must match tx_driver::execute_contract_op_into_wal identically"
        );
        assert_eq!(
            format!("{dry_resp:?}"),
            format!("{:?}", driver_out.response)
        );
        // Double-check `ContractReceipt::new_state_root` matches both roots when present.
        if let NodeRpcResponse::ContractReceipt { new_state_root, .. } = exec_resp {
            assert_eq!(new_state_root, engine.state().state_merkle_root());
        }
    }

    // Verify `dry_run_outcome_on_state` delegates unknown-account refusal to `WalEngine`
    // and leaves `ledger` bit-identical on refusal.
    let root_before_unknown = ledger.state_merkle_root();
    let unknown_addr = xcr_primitives::Address::from_bytes([0xFE; 32]);
    let bad_outcome = xcr_state_transition::Outcome::Write(xcr_state_transition::Change {
        records: vec![WalRecord::UpsertHtlc {
            htlc: xcr_wal_store::StoredHtlc {
                escrow_id: Hash32([0x99; 32]),
                sender: unknown_addr,
                recipient: bob.address(),
                amount: Amount::from_bits(1),
                hashlock: Hash32([0x88; 32]),
                expiry_unix: t0 + 100,
                status: 0,
                revealed_preimage: None,
            },
            account_updates: vec![(unknown_addr, Amount::ZERO)],
            fee_burned: Amount::ZERO,
        }],
        fees: Vec::new(),
        reply: xcr_state_transition::Reply::Receipt {
            contract_id: Hash32([0x99; 32]),
            amount: Amount::from_bits(1),
            message: "bad".to_owned(),
        },
    });
    let err = dry_run_outcome_on_state(&mut ledger, exec_fees, &bad_outcome).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(ledger.state_merkle_root(), root_before_unknown);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`C-26a`, `BI-M02`): stealth store delegates 1,153-byte record encoding/decoding to
/// `xcr_crypto::custody_codecs` and `O_NOFOLLOW` to `xcr_secrets::owner_only` (Linux ARM/ARM64/PPC
/// = `0x8000`, never `0x10000` `O_DIRECT` or `0x100000` `__O_SYNC`).
#[test]
fn c26a_stealth_store_uses_canonical_o_nofollow_and_protocol_codec() {
    assert_eq!(
        STEALTH_RECORD_BYTES,
        xcr_crypto::custody_codecs::STEALTH_OUTPUT_V2_RECORD_BYTES
    );
    assert_eq!(
        xcr_secrets::owner_only::linux_o_nofollow_for_arch("aarch64"),
        Some(0x8000)
    );
    assert_eq!(
        xcr_secrets::owner_only::linux_o_nofollow_for_arch("arm"),
        Some(0x8000)
    );
    assert_eq!(
        xcr_secrets::owner_only::linux_o_nofollow_for_arch("powerpc64"),
        Some(0x8000)
    );
    assert_eq!(
        xcr_secrets::owner_only::linux_o_nofollow_for_arch("x86_64"),
        Some(0x20000)
    );

    let dir = scratch_dir("c26a_protocol_codec");
    let recipient = StealthKeypair::from_seed(&[0x51; 32]);
    let (out, _) = derive_stealth_output(&recipient.meta_address(), &[0x52; 32]).unwrap();
    let seq = append_stealth_announcement(
        &dir,
        &out.one_time_address,
        &out.ephemeral_pub,
        out.view_tag,
        &out.kem_ciphertext,
    )
    .unwrap();
    assert_eq!(seq, 0);

    let raw = fs::read(dir.join(STEALTH_OUTPUTS_FILE)).unwrap();
    assert_eq!(raw.len(), STEALTH_RECORD_BYTES);
    let (dec_addr, dec_eph, dec_vt, dec_ct) =
        xcr_crypto::custody_codecs::decode_stealth_output_v2_record(&raw)
            .expect("protocol custody_codecs must decode stealth_outputs_v2.bin record");
    assert_eq!(dec_addr, out.one_time_address);
    assert_eq!(dec_eph, out.ephemeral_pub);
    assert_eq!(dec_vt, out.view_tag);
    assert_eq!(dec_ct, out.kem_ciphertext);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-01`): `execute_pq_pool_rpc_full` short-circuits non-pool RPCs and read-only
/// pool queries BEFORE entering `conserving` or touching/cloning `stealth_announcements`.
#[test]
fn h01_pq_pool_rpc_short_circuits_non_pool_and_read_queries() {
    let dir = scratch_dir("h01_pq_short_circuit");
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let chain = crate::test_chain();
    let rules = crate::test_genesis_rules();
    let mut fees = 0i128;

    let recipient = StealthKeypair::from_seed(&[0x61; 32]);
    let (out, _) = derive_stealth_output(&recipient.meta_address(), &[0x62; 32]).unwrap();
    let mut anns = BTreeMap::new();
    anns.insert(
        out.one_time_address,
        (out.ephemeral_pub, out.view_tag, out.kem_ciphertext.clone()),
    );
    let root_before = ledger.state_merkle_root();

    // Non-pool RPC returns `Ok(None)` immediately.
    let res = crate::pq_pool::execute_pq_pool_rpc_full(
        &chain,
        &NodeRpcRequest::GetPollSummary,
        &mut ledger,
        &mut anns,
        Some(&dir),
        &mut fees,
        &rules,
    )
    .unwrap();
    assert!(res.is_none());

    // Read-only pool queries (`GetPqPoolNotes`, `CheckPqNullifiers`, `GetPoolWitnesses`) execute
    // directly without opening a `conserving` stage or mutating `anns` / `ledger`.
    for req in [
        NodeRpcRequest::GetPqPoolNotes { start_index: 0 },
        NodeRpcRequest::CheckPqNullifiers {
            nullifiers: vec![[0x11; 32]],
        },
        NodeRpcRequest::GetPoolWitnesses {
            positions: vec![0],
            era: Some(0),
        },
    ] {
        let (resp, mutated, emitted) = crate::pq_pool::execute_pq_pool_rpc_full(
            &chain,
            &req,
            &mut ledger,
            &mut anns,
            Some(&dir),
            &mut fees,
            &rules,
        )
        .unwrap()
        .expect("pool query must be handled");
        assert!(!mutated, "{resp:?}");
        assert!(emitted.is_empty());
        assert_eq!(ledger.state_merkle_root(), root_before);
        assert_eq!(anns.len(), 1);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-05`): `conserving()` commits and fsyncs inside one atomic stage boundary so
/// any error during operation or commit rolls back BOTH `LedgerState` and `*unsettled_fee_bits`.
#[test]
fn h05_conserving_rolls_back_state_and_fees_on_wal_error() {
    let dir = scratch_dir("h05_conserving_rollback");
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let alice = xcr_contracts::keys::account_keypair(&[0x71; 32]);
    ledger
        .append(WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_bits(u128::MAX),
            ),
        })
        .unwrap();

    let root_before = ledger.state_merkle_root();
    let mut fees = 500i128;

    // 1. WAL validation error (`UnknownAccount`) after bumping `fees` rolls back both.
    let ghost = xcr_primitives::Address::from_bytes([0xEE; 32]);
    let err = conserving(&mut ledger, &mut fees, |staged, staged_fees| {
        *staged_fees += 250;
        staged.append_nosync(WalRecord::UpsertPayChan {
            channel: xcr_wal_store::StoredPayChannel {
                channel_id: Hash32([0x44; 32]),
                payer: ghost,
                payer_pubkey: alice.public_key(),
                payee: alice.address(),
                deposit: Amount::from_bits(10),
                expiry_unix: 2_000_000_000,
                closed: false,
                settled_amount: Amount::ZERO,
            },
            account_updates: vec![(ghost, Amount::ZERO)],
            fee_burned: Amount::ZERO,
        })
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(fees, 500);
    assert_eq!(ledger.state_merkle_root(), root_before);

    // 2. Conservation breach rolls back both staged records and `*unsettled_fee_bits`.
    let err = conserving(&mut ledger, &mut fees, |staged, staged_fees| {
        *staged_fees += 999;
        staged.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: Hash32([0x45; 32]),
            oracle_report: None,
            free_slot: None,
            account_updates: vec![(alice.address(), Amount::from_credits(10).unwrap())],
            fee_burned: Amount::ZERO,
        })
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(fees, 500);
    assert_eq!(ledger.state_merkle_root(), root_before);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-08`): `stealth_outputs_since_bounded` enforces a strict per-call scan record
/// cap with monotonic cursor progress (preventing unbounded full-file linear scan DoS), and
/// `StealthAnnouncementLog::sync_from_dir` + `stealth_outputs_since_indexed` match disk results.
#[test]
fn h08_stealth_outputs_since_enforces_scan_budget_and_indexed_sync_matches_disk() {
    let dir = scratch_dir("h08_bounded_scan_and_index");
    let recipient = StealthKeypair::from_seed(&[0x81; 32]);
    let (sample, _) = derive_stealth_output(&recipient.meta_address(), &[0x82; 32]).unwrap();
    let target_vt = 0xFEu8;
    let filler_vt = 0x01u8;

    let mut batch = Vec::with_capacity(250);
    for seq in 0..250u64 {
        let mut addr = [0u8; 32];
        addr[..8].copy_from_slice(&seq.to_le_bytes());
        addr[31] = 0x77;
        let vt = if seq == 10 || seq == 220 {
            target_vt
        } else {
            filler_vt
        };
        batch.push((
            xcr_primitives::Address::from_bytes(addr),
            (sample.ephemeral_pub, vt, sample.kem_ciphertext.clone()),
        ));
    }
    append_stealth_announcements_batch(&dir, &batch).unwrap();

    // Scan budget = 100 records per call:
    // Page 1 inspects [0..100), finds seq 10, stops at scan budget with `next_seq = 100`.
    let p1 = stealth_outputs_since_bounded(&dir, 0, Some(target_vt), 10, 100, |_| true).unwrap();
    assert_eq!(p1.items.len(), 1);
    assert_eq!(p1.items[0].seq, 10);
    assert!(p1.has_more);
    assert_eq!(p1.next_seq, 100);
    assert_eq!(p1.total_seq, 250);

    // Page 2 inspects [100..200), finds 0 matches, still advances `next_seq = 200` monotonically!
    let p2 = stealth_outputs_since_bounded(&dir, p1.next_seq, Some(target_vt), 10, 100, |_| true)
        .unwrap();
    assert!(p2.items.is_empty());
    assert!(p2.has_more);
    assert_eq!(p2.next_seq, 200);

    // Page 3 inspects [200..250), finds seq 220, reaches EOF (`has_more = false`).
    let p3 = stealth_outputs_since_bounded(&dir, p2.next_seq, Some(target_vt), 10, 100, |_| true)
        .unwrap();
    assert_eq!(p3.items.len(), 1);
    assert_eq!(p3.items[0].seq, 220);
    assert!(!p3.has_more);
    assert_eq!(p3.next_seq, 250);

    // Indexed `StealthAnnouncementLog` + incremental `sync_from_dir` matches identically.
    let mut log = StealthAnnouncementLog::open_from_dir(&dir).unwrap();
    assert_eq!(log.len(), 250);
    assert_eq!(log.sync_from_dir(&dir).unwrap(), 0);
    let indexed = stealth_outputs_since_indexed(&log, 0, Some(target_vt), 10, |_| true);
    let seqs: Vec<u64> = indexed.items.iter().map(|i| i.seq).collect();
    assert_eq!(seqs, vec![10, 220]);

    // Append 1 more target announcement and incrementally tail-sync only the delta!
    let extra_addr = xcr_primitives::Address::from_bytes([0xDD; 32]);
    append_stealth_announcement(
        &dir,
        &extra_addr,
        &sample.ephemeral_pub,
        target_vt,
        &sample.kem_ciphertext,
    )
    .unwrap();
    assert_eq!(log.sync_from_dir(&dir).unwrap(), 1);
    let indexed2 = stealth_outputs_since_indexed(&log, 0, Some(target_vt), 10, |_| true);
    let seqs2: Vec<u64> = indexed2.items.iter().map(|i| i.seq).collect();
    assert_eq!(seqs2, vec![10, 220, 250]);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 H-10`): a forged `ClaimStealthUtxo` targeting a seal-reserved stealth output
/// MUST NOT remove the entry from `reserved_stealth` or `stealth_announcements`, allowing the
/// genuine owner's claim in the same seal to succeed cleanly.
#[test]
fn h10_forged_stealth_claim_cannot_grief_reserved_stealth() {
    let dir = scratch_dir("h10_reserved_stealth_grief");
    let chain = crate::test_chain();
    let rules = crate::test_genesis_rules();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();

    // Seed circulating supply so claim fee burn succeeds.
    let total_seed = Amount::from_credits(100).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(0),
            minted_emission: total_seed,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();

    let victim_acct = xcr_contracts::keys::account_keypair(&[0x91; 32]);
    let attacker_acct = xcr_contracts::keys::account_keypair(&[0x92; 32]);
    for kp in [&victim_acct, &attacker_acct] {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_bits(u128::MAX),
                ),
            })
            .unwrap();
    }

    // Derive a stealth output owned by `victim_stealth` and fund it on the ledger.
    let victim_stealth = StealthKeypair::from_seed(&[0x93; 32]);
    let (stealth_out, _) =
        derive_stealth_output(&victim_stealth.meta_address(), &[0x94; 32]).unwrap();
    let ota = stealth_out.one_time_address;
    let stealth_amt = Amount::from_credits(5).unwrap();
    ledger
        .append(WalRecord::RecordFastFinality {
            tx_id: Hash32([0x95; 32]),
            sender: victim_acct.address(),
            new_nonce: 1,
            new_balance: Amount::from_credits(5).unwrap(),
            new_daily_spent: stealth_amt,
            day_index: 0,
            recipient_stealth: ota,
            stealth_amount: stealth_amt,
            fee_worker: Amount::ZERO,
            fee_burned: Amount::ZERO,
            nullifier: None,
            epoch: xcr_primitives::EpochId(0),
        })
        .unwrap();

    let mut reserved_stealth = BTreeMap::new();
    reserved_stealth.insert(ota, stealth_amt);
    let mut anns = BTreeMap::new();
    anns.insert(
        ota,
        (
            stealth_out.ephemeral_pub,
            stealth_out.view_tag,
            stealth_out.kem_ciphertext.clone(),
        ),
    );
    let mut fees = 0i128;

    // 1. Attacker submits a FORGED ClaimStealthUtxo targeting `ota`.
    let stealth_tweak = victim_stealth
        .scan_and_open(&stealth_out)
        .expect("victim scans own stealth output");
    let forged = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address: ota,
        claimant_account: attacker_acct.address(),
        claimant_pubkey: attacker_acct.public_key(),
        spend_pub: victim_stealth.meta_address().spend_pub,
        stealth_tweak,
        claim_signature: vec![0xAA; 64],
    };
    let (forged_resp, forged_mutated, _) = crate::account_ops::execute_account_rpc(
        &chain,
        &forged,
        &mut ledger,
        &mut anns,
        &mut fees,
        &rules,
        NetworkProfile::LocalDevnet,
        Some(&mut reserved_stealth),
        1_800_000_000,
    )
    .unwrap()
    .expect("ClaimStealthUtxo handled");
    assert!(!forged_mutated, "{forged_resp:?}");
    assert_eq!(
        reserved_stealth.get(&ota),
        Some(&stealth_amt),
        "forged claim MUST NOT evict reserved_stealth entry"
    );
    assert!(anns.contains_key(&ota));

    // 2. Genuine owner signs a valid ClaimStealthUtxo using the preserved reservation!
    let genuine = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address: ota,
        claimant_account: victim_acct.address(),
        claimant_pubkey: victim_acct.public_key(),
        spend_pub: [0u8; 32],
        stealth_tweak,
        claim_signature: victim_stealth
            .sign_claim(&chain, &ota, &victim_acct.address(), &stealth_tweak)
            .to_bytes(),
    };
    let (ok_resp, ok_mutated, _) = crate::account_ops::execute_account_rpc(
        &chain,
        &genuine,
        &mut ledger,
        &mut anns,
        &mut fees,
        &rules,
        NetworkProfile::LocalDevnet,
        Some(&mut reserved_stealth),
        1_800_000_000,
    )
    .unwrap()
    .expect("genuine ClaimStealthUtxo handled");
    assert!(ok_mutated, "{ok_resp:?}");
    assert!(!reserved_stealth.contains_key(&ota));
    assert!(!anns.contains_key(&ota));

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`13 M-01`): `dry_run_operation` and open WAL groups (`begin_group`) never leak
/// stealth announcements to memory or `stealth_outputs_v2.bin`.
#[test]
fn m01_dry_run_and_open_group_estate_cascade_do_not_leak_stealth_announcements() {
    let dir = scratch_dir("m01_estate_dry_run");
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let owner = xcr_contracts::keys::account_keypair(&[0xa1; 32]).address();
    let heir_stealth = StealthKeypair::from_seed(&[0xa2; 32]);
    let policy = xcr_primitives::LegacySplitPolicy {
        version: xcr_primitives::LEGACY_POLICY_VERSION_V1,
        owner,
        allocations: vec![
            xcr_contracts::inheritance::build_stealth_legacy_allocation(
                &heir_stealth.meta_address(),
                10_000,
                "",
                &[0xa4; 32],
            )
            .unwrap(),
        ],
        inactivity_epochs: 10,
        grace_epochs: 2,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32([0xa3; 32]),
    };
    let mut anns = BTreeMap::new();
    let root_before = ledger.state_merkle_root();

    // 1. Dry-run must leave `anns`, `ledger`, and disk untouched.
    let (dry_res, count) = ledger
        .try_dry_run_operation(|l| {
            crate::inheritance::pay_estate(
                Hash32([0xa5; 32]),
                owner,
                &policy,
                Amount::from_credits(3).unwrap(),
                l,
                &mut anns,
                Some(&dir),
            )
        })
        .unwrap();
    assert!(dry_res.is_ok());
    assert!(count > 0);
    assert!(
        anns.is_empty(),
        "dry-run must not mutate stealth_announcements"
    );
    assert!(!dir.join(STEALTH_OUTPUTS_FILE).exists());
    assert_eq!(ledger.state_merkle_root(), root_before);

    // 2. Inside an uncommitted `begin_group()`, disk must NOT receive announcements prematurely.
    ledger.begin_group();
    crate::inheritance::pay_estate(
        Hash32([0xa6; 32]),
        owner,
        &policy,
        Amount::from_credits(3).unwrap(),
        &mut ledger,
        &mut anns,
        Some(&dir),
    )
    .unwrap();
    assert!(
        !dir.join(STEALTH_OUTPUTS_FILE).exists(),
        "uncommitted WAL group must not write stealth_outputs_v2.bin prematurely"
    );
    ledger.abort_group().unwrap();
    assert_eq!(ledger.state_merkle_root(), root_before);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`BI-H07`, `C-18`, Holder Consent, `ReplaceEscapeKey`): verifies live §3.4
/// `tx_driver::execute_contract_op_into_wal` dispatch for `AcceptSwapOffer`, `CancelSwapOffer`,
/// `sweep_expired_swap_offers`, `SubmitHolderSignal`, `GetHolderTally`, and `ReplaceEscapeKey`.
#[test]
fn bi_h07_live_swap_holder_consent_and_replace_escape_key_wire_end_to_end() {
    let dir = scratch_dir("bi_h07_new_rpcs_e2e");
    let chain = crate::test_chain();
    let rules = crate::test_genesis_rules();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let mut swap_offers = BTreeMap::new();
    let mut fees = 0i128;

    let maker_seed = [0xb1; 32];
    let taker_seed = [0xb2; 32];
    let mut maker = xcr_contracts::keys::account_keypair(&maker_seed);
    let mut taker = xcr_contracts::keys::account_keypair(&taker_seed);
    let t0 = 1_800_000_000u64;

    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_primitives::EpochId(0),
            minted_emission: Amount::from_credits(500).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for kp in [&maker, &taker] {
        ledger
            .append(WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_bits(u128::MAX),
                ),
            })
            .unwrap();
    }

    // 1. PostSwapOffer -> AcceptSwapOffer via live `execute_contract_rpc_at` (`tx_driver`)!
    let offer1 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(5).unwrap(),
        "BTC",
        "0.001",
        Hash32([0xb3; 32]),
        3_600,
        t0 + 7_200,
    )
    .unwrap();
    let post1 = NodeRpcRequest::PostSwapOffer {
        offer_bytes: offer1.to_bytes(),
    };
    let (post_resp, post_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &post1,
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0,
    )
    .unwrap();
    assert!(post_mut, "{post_resp:?}");
    assert!(ledger.swap_offers.contains_key(&offer1.offer_id));

    let accept_fee = Amount::from_bits(rules.min_base_fee_bits * 16);
    let accept_digest = crate::contracts::swaps::swap_accept_digest(
        &chain,
        &offer1.offer_id,
        &taker.address(),
        accept_fee,
    );
    let accept_sig = xcr_sdk::sign_self_contained(&mut taker, accept_digest.as_bytes());
    let accept_req = NodeRpcRequest::AcceptSwapOffer {
        offer_id: offer1.offer_id,
        taker: taker.address(),
        taker_pubkey: taker.public_key(),
        fee: accept_fee,
        signature_bytes: accept_sig,
    };
    let (acc_resp, acc_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &accept_req,
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0 + 10,
    )
    .unwrap();
    assert!(acc_mut, "{acc_resp:?}");
    assert!(!ledger.swap_offers.contains_key(&offer1.offer_id));
    let expected_escrow =
        crate::contracts::swaps::swap_htlc_escrow_id(&chain, &offer1.offer_id, &taker.address());
    assert!(ledger.htlcs.contains_key(&expected_escrow));

    // 2. PostSwapOffer -> CancelSwapOffer via live `execute_contract_rpc_at`!
    let offer2 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(4).unwrap(),
        "BTC",
        "0.002",
        Hash32([0xb4; 32]),
        3_600,
        t0 + 7_200,
    )
    .unwrap();
    let (_, post2_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer2.to_bytes(),
        },
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0 + 20,
    )
    .unwrap();
    assert!(post2_mut);
    let cancel_fee = Amount::from_bits(rules.min_base_fee_bits * 16);
    let cancel_digest = crate::contracts::swaps::swap_cancel_digest(
        &chain,
        &offer2.offer_id,
        &maker.address(),
        cancel_fee,
    );
    let cancel_req = NodeRpcRequest::CancelSwapOffer {
        offer_id: offer2.offer_id,
        maker: maker.address(),
        maker_pubkey: maker.public_key(),
        fee: cancel_fee,
        signature_bytes: xcr_sdk::sign_self_contained(&mut maker, cancel_digest.as_bytes()),
    };
    let (can_resp, can_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &cancel_req,
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0 + 30,
    )
    .unwrap();
    assert!(can_mut, "{can_resp:?}");
    assert!(!ledger.swap_offers.contains_key(&offer2.offer_id));

    // 3. PostSwapOffer -> sweep_expired_swap_offers after expiry!
    let offer3 = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::sign_new(
        &chain,
        &maker_seed,
        Amount::from_credits(3).unwrap(),
        "BTC",
        "0.003",
        Hash32([0xb5; 32]),
        3_600,
        t0 + 500,
    )
    .unwrap();
    let (_, post3_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer3.to_bytes(),
        },
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0 + 40,
    )
    .unwrap();
    assert!(post3_mut);
    let swept =
        crate::contracts::swaps::sweep_expired_swap_offers(&mut ledger, &mut fees, t0 + 600)
            .unwrap();
    assert!(swept > 0);
    assert!(!ledger.swap_offers.contains_key(&offer3.offer_id));

    // 4. Constitutional Holder Consent (`GetHolderTally` & malformed `SubmitHolderSignal`)
    //    routed via live `execute_contract_rpc_at` AND `execute_holder_consent_rpc`!
    let pid = crate::holder_proposal_id_for_version(2);
    let get_tally = NodeRpcRequest::GetHolderTally { proposal_id: pid };
    assert!(crate::is_holder_consent_request(&get_tally));
    let (tally_resp, tally_mut) = crate::contracts::execute_contract_rpc_at(
        &chain,
        &get_tally,
        &mut ledger,
        &mut swap_offers,
        &mut fees,
        &rules,
        t0 + 700,
    )
    .unwrap();
    assert!(!tally_mut);
    assert!(matches!(
        tally_resp,
        NodeRpcResponse::HolderTally {
            found: false,
            proposal_id,
            ..
        } if proposal_id == pid
    ));
    let bad_signal = NodeRpcRequest::SubmitHolderSignal {
        signal_bytes: vec![0xDE, 0xAD],
    };
    let (sig_resp, sig_mut) = crate::execute_holder_consent_rpc(
        &chain,
        &bad_signal,
        &mut ledger,
        &mut fees,
        &rules,
        t0 + 700,
    )
    .unwrap()
    .expect("SubmitHolderSignal handled");
    assert!(!sig_mut);
    assert!(matches!(
        sig_resp,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    // 5. `ReplaceEscapeKey` routed via `execute_legacy_rpc` + `is_key_rotation_request`!
    let bad_replace = NodeRpcRequest::ReplaceEscapeKey(
        xcr_wire_protocol::rpc_key_rotation::EscapeKeyReplacementWire {
            tx_id: Hash32([0xb9; 32]),
            account: maker.address(),
            old_escape_root: Hash32([0x11; 32]),
            new_escape_root: Hash32([0x22; 32]),
            fee: Amount::from_bits(rules.min_base_fee_bits),
            escape_sig_slot: 0,
            escape_sig: vec![0x00; 64],
        },
    );
    assert!(crate::inheritance::is_key_rotation_request(&bad_replace));
    let (rep_resp, rep_mut, _) = crate::inheritance::execute_legacy_rpc(
        &chain,
        &bad_replace,
        &mut ledger,
        &mut fees,
        xcr_primitives::EpochId(1),
        t0 + 800,
        &rules,
    )
    .unwrap()
    .expect("ReplaceEscapeKey must be routed by execute_legacy_rpc");
    assert!(!rep_mut, "{rep_resp:?}");
    assert!(matches!(
        rep_resp,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`DA-P4-HIGH-02`, `RC-CORE-1-02`): verifies that:
/// 1. Pre-commit `append_pre_commit_contract_bond_refunds_into_wal` (called inside an open WAL
///    commit group BEFORE `commit_group()`) promotes genuinely cold-evicted bond owners from
///    `DiskStateStore`, emits durable WAL bond-refund records
///    (`SetStateBondLockWithOwner { locked_bond_bits: 0 }` + `UpsertAccount` /
///    `ArchiveRecord::Snapshot`), supports atomic `rollback_group()`, conserves total supply
///    bit-for-bit, handles multiple closed contracts per owner + cold-evicted owners + archived
///    stubs + `StoredOfflineAllowance` / `StoredMilestonePledge` predicates with ZERO drift vs
///    `xcr_state_transition::fee_market::prune_closed_contracts_with_bond_refunds`;
/// 2. Post-commit `run_post_seal_hygiene_consensus` is 100% strictly root-preserving (`EX-05`:
///    `root_after == root_before`, zero post-commit WAL mutations) while pruning closed contract
///    metadata from RAM;
/// 3. `compact_checkpoint_streaming()` is 100% strictly root-preserving even when a closed
///    contract still holds an unrefunded state bond;
/// 4. Standalone `prune_closed_contracts_with_bond_refunds` fails closed with `InvalidInput`
///    inside an open WAL group (`begin_group()`) or atomic stage (`RC-CORE-2A-01`), works cleanly
///    outside a group/stage, and WAL replay from disk reproduces bit-identical balances, stubs,
///    and `state_merkle_root()`.
#[test]
fn da_p4_high02_prune_closed_contracts_emits_conserved_wal_bond_refunds_and_matches_protocol() {
    use std::collections::BTreeSet;
    use xcr_primitives::{Address, EpochId};
    use xcr_wal_store::disk_state_store::DiskStateStoreConfig;
    use xcr_wal_store::{ArchiveRecord, ArchivedAccountStub, LedgerState};

    let dir = scratch_dir("da_p4_high02_bond_refund_prune");
    let wal_path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open_with_disk_state(
        &wal_path,
        dir.join("cold_kv"),
        DiskStateStoreConfig {
            memtable_flush_bytes: 1024,
            max_sstables: 4,
            sync_on_write: false,
        },
    )
    .unwrap();
    ledger.set_cold_eviction_enabled(true);

    let alice = xcr_contracts::keys::account_keypair(&[0xc1; 32]);
    let bob = xcr_contracts::keys::account_keypair(&[0xc2; 32]);
    let charlie_addr = Address::from_bytes([0xc3; 32]);

    let bond_a1 = 2_000_000u128;
    let bond_a2 = 1_500_000u128;
    let bond_bob = 3_000_000u128;
    let bond_bob_oa = 400_000u128;
    let bond_charlie = 500_000u128;
    let total_bonds = bond_a1 + bond_a2 + bond_bob + bond_bob_oa + bond_charlie;

    let alice_start = Amount::from_credits(50).unwrap();
    let bob_start = Amount::from_credits(40).unwrap();
    let charlie_archived_start = 10_000_000u128;

    let v_a1 = Hash32([0xd1; 32]);
    let v_a2 = Hash32([0xd2; 32]);
    let v_bob = Hash32([0xd3; 32]);
    let v_bob_oa = Hash32([0xd5; 32]);
    let v_charlie = Hash32([0xd4; 32]);

    let now_unix = 2_000_000_000u64;
    let grace = xcr_wal_store::HTLC_PREIMAGE_GRACE_SECS;

    // Phase 1: Seed accounts & archived stub, then ACTUALLY evict Alice & Bob into cold
    // `DiskStateStore` (`RC-CORE-1-02` E: genuinely exercise cold-eviction promotion!).
    let account_records = vec![
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        },
        WalRecord::UpsertAccount {
            address: alice.address(),
            public_key: alice.public_key(),
            state: AccountState::new(
                alice_start
                    .checked_sub(Amount::from_bits(bond_a1 + bond_a2))
                    .unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        WalRecord::UpsertAccount {
            address: bob.address(),
            public_key: bob.public_key(),
            state: AccountState::new(
                bob_start
                    .checked_sub(Amount::from_bits(bond_bob + bond_bob_oa))
                    .unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        WalRecord::Archive(ArchiveRecord::Snapshot {
            roots: Vec::new(),
            stubs: vec![(
                charlie_addr,
                ArchivedAccountStub {
                    nonce_floor: 1,
                    outstanding: 1,
                    archived_bits: charlie_archived_start,
                },
            )],
        }),
    ];

    let contract_records = vec![
        // Two spent ScriptVaults bonded by Alice (verifies cumulative same-owner refunds in one batch!).
        WalRecord::UpsertScriptVault {
            vault: xcr_state::StoredScriptVault {
                vault_id: v_a1,
                depositor: alice.address(),
                script_hash: Hash32([0x01; 32]),
                amount: Amount::ZERO,
                spent: true,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: v_a1,
            owner: alice.address(),
            locked_bond_bits: bond_a1,
        },
        WalRecord::UpsertScriptVault {
            vault: xcr_state::StoredScriptVault {
                vault_id: v_a2,
                depositor: alice.address(),
                script_hash: Hash32([0x02; 32]),
                amount: Amount::ZERO,
                spent: true,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: v_a2,
            owner: alice.address(),
            locked_bond_bits: bond_a2,
        },
        // One cancelled CancellableSend bonded by cold-evicted Bob.
        WalRecord::UpsertCancellableSend {
            tx_id: v_bob,
            send: xcr_state::StoredCancellableSend {
                send_id: v_bob,
                sender: bob.address(),
                recipient: alice.address(),
                amount: Amount::ZERO,
                cancel_until_unix: 100,
                status: xcr_state::CANCELLABLE_CANCELLED,
                copilot_at_creation: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: v_bob,
            owner: bob.address(),
            locked_bond_bits: bond_bob,
        },
        // One recently closed OfflineAllowance (before 30-day retention) bonded by cold-evicted Bob:
        // verifies ZERO consensus predicate drift with `xcr_state_transition::fee_market`!
        WalRecord::UpsertOfflineAllowance {
            tx_id: v_bob_oa,
            allowance: xcr_state::StoredOfflineAllowance {
                allowance_id: v_bob_oa,
                owner: bob.address(),
                owner_pubkey: bob.public_key(),
                amount: Amount::ZERO,
                pay_until_unix: now_unix.saturating_sub(100),
                claims_until_unix: now_unix.saturating_sub(10),
                paid_out: Amount::ZERO,
                double_spent: false,
                closed: true,
                claims: Vec::new(),
            },
            auto_onboard_account: None,
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: v_bob_oa,
            owner: bob.address(),
            locked_bond_bits: bond_bob_oa,
        },
        // One spent ScriptVault bonded by archived-stub Charlie.
        WalRecord::UpsertScriptVault {
            vault: xcr_state::StoredScriptVault {
                vault_id: v_charlie,
                depositor: charlie_addr,
                script_hash: Hash32([0x04; 32]),
                amount: Amount::ZERO,
                spent: true,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        WalRecord::SetStateBondLockWithOwner {
            object_id: v_charlie,
            owner: charlie_addr,
            locked_bond_bits: bond_charlie,
        },
    ];

    // Mirror exact pre-prune state in a pure `LedgerState` for protocol parity comparison!
    let mut proto_state = LedgerState::new();
    for rec in account_records.iter().chain(contract_records.iter()) {
        proto_state.apply_in_memory(rec.clone(), true);
    }
    ledger.append_batch(account_records).unwrap();

    // Actually evict Alice and Bob out of hot RAM into cold `DiskStateStore`!
    let evicted_cold = ledger
        .evict_cold_accounts_keeping_hot(0, &BTreeSet::new())
        .unwrap();
    assert_eq!(evicted_cold, 2, "both Alice and Bob must be evicted cold");
    assert!(
        ledger.has_cold_evicted_accounts(),
        "cold eviction branch must genuinely be active"
    );
    assert!(!ledger.accounts.contains_key(&alice.address()));
    assert!(!ledger.accounts.contains_key(&bob.address()));

    ledger.append_batch(contract_records).unwrap();
    assert!(
        !ledger.accounts.contains_key(&alice.address())
            && !ledger.accounts.contains_key(&bob.address()),
        "Alice and Bob must still be cold-evicted before pre-commit bond refund promotion"
    );
    assert_eq!(ledger.state_merkle_root(), proto_state.state_merkle_root());
    assert_eq!(ledger.state_bonds_total_bits, total_bonds);

    let conserved_before = ledger.accounts_total_bits
        + ledger.locked_contracts_total_bits
        + ledger.archived_stubs[&charlie_addr].archived_bits;
    let pre_refund_root = ledger.state_merkle_root();

    // Calling `append_pre_commit_contract_bond_refunds_into_wal` outside an open WAL group fails closed.
    assert_eq!(
        crate::hygiene::append_pre_commit_contract_bond_refunds_into_wal(
            &mut ledger,
            now_unix,
            grace,
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::InvalidInput
    );

    // `compact_checkpoint_streaming()` MUST stay strictly root-preserving even with unrefunded
    // bonds on closed contracts (zero consensus-mutating WAL records emitted during compaction!).
    let _ = ledger.compact_checkpoint_streaming().unwrap();
    assert_eq!(
        ledger.state_merkle_root(),
        pre_refund_root,
        "RC-CORE-1-02: WAL compaction must never mutate state_merkle_root()"
    );
    assert_eq!(ledger.state_bonds_total_bits, total_bonds);

    // Run canonical protocol in-memory `prune_closed_contracts_with_bond_refunds` on `proto_state`.
    let (proto_evicted, proto_refunded) =
        xcr_state_transition::fee_market::prune_closed_contracts_with_bond_refunds(
            &mut proto_state,
            now_unix,
            grace,
        );
    assert_eq!(proto_evicted, 4);
    assert_eq!(proto_refunded, total_bonds);

    // Verify atomic `SealCommitTx`-style rollback inside an open WAL group!
    ledger.begin_group();
    let (rb_count, rb_bits) = crate::hygiene::append_pre_commit_contract_bond_refunds_into_wal(
        &mut ledger,
        now_unix,
        grace,
    )
    .unwrap();
    assert_eq!(rb_count, 5);
    assert_eq!(rb_bits, total_bonds);
    assert_eq!(ledger.state_bonds_total_bits, 0);
    ledger.rollback_group();
    assert_eq!(
        ledger.state_merkle_root(),
        pre_refund_root,
        "rolling back open WAL group must restore pre-refund state_merkle_root() bit-for-bit"
    );
    assert_eq!(ledger.state_bonds_total_bits, total_bonds);

    // Re-evict Bob to cold before the real commit so promotion is verified on the committed path too!
    // (Note: Bob is protected while bonded, so promote already ran cleanly during rollback probe above;
    // Alice/Bob balances are back to pre-refund values.)
    let records_before = ledger.record_count();

    // Real pre-commit atomic bond-refund inside `SealCommitTx`'s open WAL group -> `commit_group()`!
    ledger.begin_group();
    let (refunded_contracts, refunded_bits) =
        crate::hygiene::append_pre_commit_contract_bond_refunds_into_wal(
            &mut ledger,
            now_unix,
            grace,
        )
        .unwrap();
    assert_eq!(refunded_contracts, 5);
    assert_eq!(refunded_bits, total_bonds);
    ledger.commit_group().unwrap();
    assert!(
        ledger.record_count() >= records_before + 10,
        "5 bond refunds must emit 10 WAL records (SetStateBondLockWithOwner + credit each)"
    );
    assert_eq!(ledger.state_bonds_total_bits, 0);
    assert_eq!(ledger.locked_contracts_total_bits, 0);
    assert_eq!(ledger.accounts[&alice.address()].state.balance, alice_start);
    assert_eq!(ledger.accounts[&bob.address()].state.balance, bob_start);
    assert_eq!(
        ledger.archived_stubs[&charlie_addr].archived_bits,
        charlie_archived_start + bond_charlie
    );

    let root_after_commit = ledger.state_merkle_root();
    assert_eq!(
        root_after_commit,
        proto_state.state_merkle_root(),
        "DA-P4-HIGH-02: pre-commit WAL bond refunds must match protocol state_merkle_root() bit-for-bit"
    );

    // Run strictly root-preserving post-commit `run_post_seal_hygiene_consensus` (`EX-05`):
    // MUST prune closed contract RAM entries with ZERO WAL writes and ZERO root mutation!
    let records_after_commit = ledger.record_count();
    let cfg = crate::hygiene::PostSealHygieneConfig {
        persist_wal_compaction: false,
        htlc_preimage_grace_secs: grace,
        ..crate::hygiene::PostSealHygieneConfig::default()
    };
    let report = crate::hygiene::run_post_seal_hygiene_consensus(
        &mut ledger,
        EpochId(2),
        now_unix,
        &cfg,
        &crate::hygiene::ConsensusExcludedAccounts::from_consensus_inputs(
            BTreeSet::new(),
            BTreeSet::new(),
        ),
    )
    .unwrap();
    assert_eq!(report.closed_contracts_pruned, 4);
    assert_eq!(
        ledger.record_count(),
        records_after_commit,
        "EX-05: post-commit hygiene must emit zero WAL records"
    );
    assert_eq!(
        ledger.state_merkle_root(),
        root_after_commit,
        "EX-05: post-commit hygiene must preserve state_merkle_root() bit-for-bit"
    );

    let conserved_after = ledger.accounts_total_bits
        + ledger.locked_contracts_total_bits
        + ledger.archived_stubs[&charlie_addr].archived_bits;
    assert_eq!(
        conserved_after, conserved_before,
        "DA-P4-HIGH-02: bond refunds on pruning must conserve total supply bit-for-bit"
    );

    let expected_root = ledger.state_merkle_root();
    drop(ledger);

    // Reopen `credit.wal` from disk: emitted WAL bond-refund records MUST replay bit-for-bit!
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_bonds_total_bits, 0);
    assert_eq!(reopened.locked_contracts_total_bits, 0);
    assert_eq!(
        reopened.accounts[&alice.address()].state.balance,
        alice_start
    );
    assert_eq!(reopened.accounts[&bob.address()].state.balance, bob_start);
    assert_eq!(
        reopened.archived_stubs[&charlie_addr].archived_bits,
        charlie_archived_start + bond_charlie
    );
    assert_eq!(
        reopened.state_merkle_root(),
        expected_root,
        "replaying emitted WAL bond refund records must reproduce bit-identical state_merkle_root()"
    );

    // Also verify standalone `prune_closed_contracts_with_bond_refunds` works cleanly outside a group.
    let v_extra = Hash32([0xd9; 32]);
    let bond_extra = 250_000u128;
    let alice_minus_extra = alice_start
        .checked_sub(Amount::from_bits(bond_extra))
        .unwrap();
    reopened
        .append_batch(vec![
            WalRecord::UpsertAccount {
                address: alice.address(),
                public_key: alice.public_key(),
                state: AccountState::new(alice_minus_extra, Amount::from_credits(100).unwrap()),
            },
            WalRecord::UpsertScriptVault {
                vault: xcr_state::StoredScriptVault {
                    vault_id: v_extra,
                    depositor: alice.address(),
                    script_hash: Hash32([0x09; 32]),
                    amount: Amount::ZERO,
                    spent: true,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetStateBondLockWithOwner {
                object_id: v_extra,
                owner: alice.address(),
                locked_bond_bits: bond_extra,
            },
        ])
        .unwrap();

    // `RC-CORE-2A-01`: calling standalone `prune_closed_contracts_with_bond_refunds` inside an
    // open WAL group (`begin_group()`) or open atomic stage (`execute_atomic_operation`) MUST
    // fail closed with `InvalidInput` and leave state, bonds, and closed contracts untouched.
    let root_before_refusal = reopened.state_merkle_root();
    let records_before_refusal = reopened.record_count();
    reopened.begin_group();
    let open_group_err = reopened
        .prune_closed_contracts_with_bond_refunds(now_unix, grace)
        .unwrap_err();
    assert_eq!(open_group_err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(reopened.state_bonds_total_bits, bond_extra);
    assert!(reopened.script_vaults.contains_key(&v_extra));
    assert_eq!(
        reopened.accounts[&alice.address()].state.balance,
        alice_minus_extra
    );
    assert_eq!(reopened.state_merkle_root(), root_before_refusal);
    assert_eq!(reopened.record_count(), records_before_refusal);
    reopened.rollback_group();
    assert_eq!(reopened.state_merkle_root(), root_before_refusal);

    let open_stage_err = reopened
        .execute_atomic_operation(|staged| {
            staged.prune_closed_contracts_with_bond_refunds(now_unix, grace)
        })
        .unwrap_err();
    assert_eq!(open_stage_err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(reopened.state_bonds_total_bits, bond_extra);
    assert!(reopened.script_vaults.contains_key(&v_extra));
    assert_eq!(
        reopened.accounts[&alice.address()].state.balance,
        alice_minus_extra
    );
    assert_eq!(reopened.state_merkle_root(), root_before_refusal);
    assert_eq!(reopened.record_count(), records_before_refusal);

    let (standalone_evicted, standalone_refunded) = reopened
        .prune_closed_contracts_with_bond_refunds(now_unix, grace)
        .unwrap();
    assert_eq!(standalone_evicted, 1);
    assert_eq!(standalone_refunded, bond_extra);
    assert_eq!(
        reopened.accounts[&alice.address()].state.balance,
        alice_start
    );

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
