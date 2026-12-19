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

use xcr_crypto::{STEALTH_KEM_CT_BYTES, StealthKeypair, derive_stealth_output};
use xcr_primitives::{AccountState, Amount, EpochId, FeeSplit, Hash32};
use xcr_wal_store::{PersistentLedger, WalRecord};

use crate::{
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, STEALTH_OUTPUTS_FILE, STEALTH_RECORD_BYTES,
    StealthAnnouncementLog, add_unsettled_fee, append_stealth_announcement,
    append_stealth_announcement_nosync, append_stealth_announcements_batch, conserved_bits,
    conserving, dry_run_outcome_on_state, is_valid_stealth_announcement,
    rewrite_stealth_announcements_durably, stealth_outputs_since, sync_stealth_announcements_file,
    try_add_unsettled_fee,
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
    let (res, emitted) = ledger.dry_run_operation(|staged| {
        crate::inheritance::distribute_amount_to_legacy_allocations(
            Hash32([0xD1; 32]),
            alice.address(),
            std::slice::from_ref(&alloc),
            vec![(alloc.destination, Amount::from_credits(10).unwrap())],
            staged,
            &mut anns,
            Some(&dir),
        )
    });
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
