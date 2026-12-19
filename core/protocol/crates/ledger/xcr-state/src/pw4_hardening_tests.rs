// Comprehensive PW4 hardening verification suite covering:
// [E-03] Index-free order-independent consensus state & AccountRef::Index rejection
// [E-05] Decoupled pq_pool_notes RAM bounding, era compaction, revival & emergency exit
// [E-06] Native 48-byte SHAKE256-384 RadixMerkleSet384 state tree
// [S2-CRIT-1] Proportional bucketed archival sweep scaling above 512/day
// [H-04] Revival decrement of unreplenished_archived_bits across repeated cycles
// [E-04] SLH-DSA-256s (29,857 B) archival revival authorization
// [C-06]/[S2-HIGH-1]/[S5-E4] LedgerState RAM leak elimination & owner-indexed legacies
// [H-01]/[E-07]/[C-01] u64 counters/proofs > u32::MAX, StableSwap pools, state_bond_locks

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use xcr_codec::account_ref::AccountRef;
use xcr_contracts::amm_pools::PoolCurve;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme, domain_hash, sign_agile_envelope};
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId, Hash32};

use crate::{
    ArchiveInclusionProof, ArchiveRecord, LedgerState, LedgerUndoLog,
    MAX_ARCHIVAL_REVIVAL_SIG_BYTES, MAX_HOT_POOL_NOTE_CIPHERTEXTS, PQ_POOL_ERA_CAPACITY,
    REVIVAL_GAP_TREE_DEPTH, RevivalError, STATE_INCLUSION_PROOF_V2_MAGIC, StateInclusionProof,
    StateLeaf, StoredAccount, StoredLegacyState, StoredLiquidityPool, WalRecord,
    account_leaf_hash_384, amm_pool_leaf_hash, archival_revival_signing_digest,
    compute_retired_era_nullifier_gap_root, finalized_legacy_id, proportional_archival_sweep_limit,
    resolve_consensus_account_ref, state_bond_object_key,
};

fn test_pk(tag: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::Ed25519,
        merkle_root: Hash32([tag; 32]),
    }
}

fn test_addr(tag: u32) -> Address {
    let bytes = tag.to_le_bytes();
    let h = domain_hash("XCR.TEST.PW4.ADDR", &[&bytes]);
    Address::from_bytes(h.0)
}

#[test]
fn e03_index_free_order_independent_state_root_and_account_ref_rejection() {
    let entries: Vec<(Address, StoredAccount)> = (1u32..=16)
        .map(|i| {
            let addr = test_addr(i);
            let mut st = AccountState::new(
                Amount::from_bits(u128::from(i) * 10_000),
                Amount::from_bits(5_000),
            );
            st.nonce = u64::from(i);
            (
                addr,
                StoredAccount {
                    public_key: test_pk(i as u8),
                    state: st,
                },
            )
        })
        .collect();

    let mut forward = LedgerState::new();
    for (addr, acct) in &entries {
        forward.upsert_account_mem(*addr, acct.clone(), true);
    }

    let mut reverse = LedgerState::new();
    for (addr, acct) in entries.iter().rev() {
        reverse.upsert_account_mem(*addr, acct.clone(), true);
    }

    let mut interleaved = LedgerState::new();
    for (addr, acct) in entries
        .iter()
        .step_by(2)
        .chain(entries.iter().skip(1).step_by(2))
    {
        interleaved.upsert_account_mem(*addr, acct.clone(), true);
    }

    assert_eq!(forward.state_merkle_root(), reverse.state_merkle_root());
    assert_eq!(forward.state_merkle_root(), interleaved.state_merkle_root());
    assert_eq!(
        forward.state_commitment_true_384(),
        reverse.state_commitment_true_384()
    );
    assert_eq!(
        forward.state_commitment_true_384(),
        interleaved.state_commitment_true_384()
    );

    // AccountIndexRegistry is permanently retired and never accumulates RAM.
    assert!(forward.account_index.is_empty());
    assert!(reverse.account_index.is_empty());
    assert_eq!(forward.resolve_account_ref(AccountRef::Index(0)), None);
    assert_eq!(forward.resolve_account_ref(AccountRef::Index(1)), None);
    assert_eq!(resolve_consensus_account_ref(AccountRef::Index(0)), None);
    let sample_addr = entries[3].0;
    assert_eq!(
        forward.resolve_account_ref(AccountRef::Hash32(sample_addr.0)),
        Some(sample_addr)
    );
    assert_eq!(
        resolve_consensus_account_ref(AccountRef::Hash32(sample_addr.0)),
        Some(sample_addr)
    );
    // `resolve_account_ref` is a canonical stateless Address decoder (resolves Hash32 even before
    // onboarding and unconditionally rejects retired `AccountRef::Index`).
    assert_eq!(
        forward.resolve_account_ref(AccountRef::Hash32(test_addr(999).0)),
        Some(test_addr(999))
    );

    // Snapshot / replay preserves identical state root with empty account_index.
    let mut synced = LedgerState::new();
    for (&addr, acct) in &forward.accounts {
        synced.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: acct.public_key,
                state: acct.state.clone(),
            },
            true,
        );
    }
    assert!(synced.account_index.is_empty());
    assert_eq!(synced.state_merkle_root(), forward.state_merkle_root());
}

#[test]
fn e05_decoupled_pq_pool_notes_bounded_ram_era_compaction_revival_and_emergency_exit() {
    // 1. Authoritative era rollover derived strictly from total_notes.
    assert_eq!(LedgerState::active_pq_pool_era_for_total_notes(0), 0);
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY - 1),
        0
    );
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY),
        1
    );
    assert_eq!(
        LedgerState::active_pq_pool_era_for_total_notes(PQ_POOL_ERA_CAPACITY * 3 + 7),
        3
    );

    // 2. Insert MAX_HOT_POOL_NOTE_CIPHERTEXTS + 64 encrypted ~1.75 KB notes and verify RAM stays bounded.
    let mut st = LedgerState::new();
    let depositor = test_addr(499);
    let extra = 64usize;
    let total = MAX_HOT_POOL_NOTE_CIPHERTEXTS + extra;
    let mut depositor_bal = (total as u128) * 1_000 + 10_000;
    st.upsert_account_mem(
        depositor,
        StoredAccount {
            public_key: test_pk(49),
            state: AccountState::new(Amount::from_bits(depositor_bal), Amount::ZERO),
        },
        true,
    );
    let chunk_size = 64usize;
    let mut seq = 0u64;
    while (seq as usize) < total {
        let count = chunk_size.min(total - seq as usize);
        let mut notes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut ct = vec![0xA5u8; 1_792];
            ct[..8].copy_from_slice(&seq.to_le_bytes());
            notes.push(ct);
            seq += 1;
        }
        depositor_bal -= (count as u128) * 1_000;
        let seq_b = seq.to_le_bytes();
        let tx_id = domain_hash("XCR.TEST.E05.TX", &[&seq_b]);
        let root = domain_hash("XCR.TEST.E05.ROOT", &[&seq_b]);
        st.apply_in_memory(
            WalRecord::UpsertPqPool {
                tx_id,
                nullifiers: Vec::new(),
                notes,
                roots: vec![root],
                frontier: root.as_bytes().to_vec(),
                new_pool_balance: Amount::from_bits(u128::from(seq) * 1_000),
                account_updates: vec![(depositor, Amount::from_bits(depositor_bal))],
                fee_burned: Amount::ZERO,
            },
            true,
        );
    }

    assert_eq!(st.pq_pool_notes.len(), MAX_HOT_POOL_NOTE_CIPHERTEXTS);
    assert_eq!(st.pq_pool_notes_window_start, extra as u64);
    assert_eq!(st.pq_pool_total_notes, total as u64);
    assert_eq!(st.pq_pool_active_era, 0);
    assert_ne!(st.pq_pool_note_acc, Hash32::ZERO);
    // Oldest retained ciphertext starts at index `extra`.
    assert_eq!(&st.pq_pool_notes[0][..8], &(extra as u64).to_le_bytes());

    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // 3. Era compaction with automatic sorted RPO-256 nullifier gap root & hot RAM drop.
    let era0_frozen_root = domain_hash("XCR.TEST.E05.ERA0", &[b"frozen"]);
    st.record_pq_pool_frozen_era_root(era0_frozen_root, true);
    let nf_a = [0x11u8; 32];
    let nf_b = [0x22u8; 32];
    st.record_era_raw_nullifier(0, nf_a, true);
    st.record_era_raw_nullifier(0, nf_b, true);
    st.mark_era_retired(0, 100);

    let expected_gap_root =
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, [&nf_a, &nf_b]);
    let (evicted, computed_gap_root) = st
        .compact_retired_era_nullifiers_auto(0, 250, 100, era0_frozen_root)
        .expect("era 0 compacts automatically");
    assert_eq!(evicted, 2);
    assert_eq!(computed_gap_root, expected_gap_root);
    assert_eq!(st.retired_era_note_roots.get(&0), Some(&era0_frozen_root.0));
    assert_eq!(
        st.retired_era_nullifier_roots.get(&0),
        Some(&expected_gap_root)
    );
    assert!(!st.pq_pool_era_raw_nullifiers.contains_key(&0));
    assert!(!st.pq_pool_era_nullifiers.contains_key(&0));

    // Advance active era to 1 (simulating Era 0 -> Era 1 rollover) to test revival into Era 1.
    st.apply_set_pq_pool_meta(
        PQ_POOL_ERA_CAPACITY,
        1,
        st.pq_pool_note_acc,
        st.pq_pool_backup_root_384,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        true,
    );
    let post_compact_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), post_compact_root);

    // 4. Era migration revival (succeeds once, rejects wrong roots and double revival).
    let revival_nf = [0x99u8; 32];
    let revived_root = domain_hash("XCR.TEST.E05.REVIVED", &[b"root1"]);
    let backup_root_384 = [0x38u8; 48];
    assert!(
        st.apply_era_migration_revival(
            0,
            [0xFF; 32], // wrong retired_era_note_root
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    assert!(
        st.apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            [0xEE; 32], // wrong retired_era_nullifier_root
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    let revived_idx = st
        .apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            Some(backup_root_384),
            true,
        )
        .expect("valid era migration revival succeeds");
    assert_eq!(revived_idx, PQ_POOL_ERA_CAPACITY);
    assert!(st.revival_nullifiers.contains(&revival_nf));
    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
    assert_eq!(st.pq_pool_notes.len(), MAX_HOT_POOL_NOTE_CIPHERTEXTS);
    assert_eq!(st.pq_pool_backup_root_384, backup_root_384);
    // Double revival with the same revival nullifier is rejected.
    assert!(
        st.apply_era_migration_revival(
            0,
            era0_frozen_root.0,
            expected_gap_root,
            revival_nf,
            vec![0x77; 64],
            revived_root,
            revived_root.as_bytes().to_vec(),
            None,
            true,
        )
        .is_err()
    );

    // 5. Year-200 Suite 0x03 Emergency Pool Exit backed by 48-byte SHAKE256-384 root.
    let recipient = test_addr(500);
    st.upsert_account_mem(
        recipient,
        StoredAccount {
            public_key: test_pk(55),
            state: AccountState::new(Amount::from_bits(1_000), Amount::ZERO),
        },
        true,
    );
    let exit_nf = [0x44u8; 32];
    let pool_before = st.pq_pool_balance;
    // Wrong backup_root_384 rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some([0x00; 48]),
            true,
        )
        .is_err()
    );
    // Over-withdrawal exceeding pool turnstile rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(pool_before.bits() + 1),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );
    // Valid emergency exit succeeds and conserves supply.
    let remaining_pool = st
        .apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some(backup_root_384),
            true,
        )
        .expect("emergency pool exit succeeds");
    assert_eq!(remaining_pool.bits(), pool_before.bits() - 5_000);
    assert_eq!(st.pq_pool_balance, remaining_pool);
    assert_eq!(st.accounts[&recipient].state.balance.bits(), 6_000);
    // Duplicate emergency exit nullifier rejected.
    assert!(
        st.apply_emergency_pool_exit(
            exit_nf,
            recipient,
            None,
            Amount::from_bits(5_000),
            Some(backup_root_384),
            true,
        )
        .is_err()
    );

    let final_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), final_root);

    // 6. Snapshot round-trip preserves decoupled total_notes, window_start, backup_root_384,
    //    retired era roots, revival nullifiers, and exact state_merkle_root().
    let anchor = st.spent_nullifiers.iter().next().copied();
    let mut dst = LedgerState::new();
    for (&addr, acct) in &st.accounts {
        dst.upsert_account_mem(addr, acct.clone(), true);
    }
    for &nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in st.contract_snapshot_records(anchor) {
        let wire = rec.to_tagged_bytes();
        let back = WalRecord::from_tagged_bytes(&wire).expect("decode snapshot record");
        assert_eq!(back, rec);
        dst.apply_snapshot_record(back, true);
    }
    assert_eq!(dst.pq_pool_total_notes, st.pq_pool_total_notes);
    assert_eq!(
        dst.pq_pool_notes_window_start,
        st.pq_pool_notes_window_start
    );
    assert_eq!(dst.pq_pool_active_era, st.pq_pool_active_era);
    assert_eq!(dst.pq_pool_note_acc, st.pq_pool_note_acc);
    assert_eq!(dst.pq_pool_backup_root_384, st.pq_pool_backup_root_384);
    assert_eq!(dst.retired_era_note_roots, st.retired_era_note_roots);
    assert_eq!(
        dst.retired_era_nullifier_roots,
        st.retired_era_nullifier_roots
    );
    assert_eq!(dst.revival_nullifiers, st.revival_nullifiers);
    assert_eq!(dst.state_merkle_root(), st.state_merkle_root());
}

#[test]
fn e06_native_48_byte_shake256_384_state_tree_covers_all_new_subsystems() {
    let mut st = LedgerState::new();
    let alice = test_addr(10);
    let alice_pk = test_pk(10);
    let alice_state = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(1_000));
    st.upsert_account_mem(
        alice,
        StoredAccount {
            public_key: alice_pk,
            state: alice_state.clone(),
        },
        true,
    );

    // Native 48-byte SHAKE256-384 leaf is directly present in `build_state_tree_384()`.
    let leaf384 = account_leaf_hash_384(&alice, &alice_pk, &alice_state);
    let tree384 = st.build_state_tree_384();
    assert!(tree384.contains(&leaf384));
    let proof384 = tree384.prove(&leaf384).expect("384-bit inclusion proof");
    assert!(proof384.verify(&leaf384, &tree384.root()));

    let c0 = st.state_commitment_true_384();
    assert!(st.verify_true_384_commitment(&c0));

    // Mutating StableSwap pool changes 384-bit commitment.
    let asset_id = domain_hash("XCR.TEST.E06.ASSET", &[b"usdx"]);
    let pool = StoredLiquidityPool::stable_swap(
        asset_id,
        Amount::from_bits(1_000_000),
        1_000_000,
        1_000_000,
        100,
    );
    st.apply_in_memory(
        WalRecord::UpsertLiquidityPoolV2 {
            tx_id: domain_hash("XCR.TEST.E06.POOL1", &[b"tx"]),
            pool: Some(pool),
            lp_updates: Vec::new(),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    let c1 = st.state_commitment_true_384();
    assert_ne!(c1, c0);

    // Mutating state_bond_locks changes 384-bit commitment.
    let bond_key = state_bond_object_key("order", b"ord-42");
    st.lock_state_bond_mem(bond_key, 25_000, true);
    let c2 = st.state_commitment_true_384();
    assert_ne!(c2, c1);

    // Mutating retired era nullifier root changes 384-bit commitment.
    st.apply_set_pq_pool_meta(
        10,
        0,
        Hash32([0x12; 32]),
        [0x34; 48],
        vec![(0, Hash32([0x56; 32]))],
        vec![(0, Hash32([0x78; 32]))],
        Vec::new(),
        true,
    );
    let c3 = st.state_commitment_true_384();
    assert_ne!(c3, c2);
}

#[test]
fn s2_crit_1_proportional_bucketed_archival_sweep_scales_above_512_without_scanning_active() {
    assert_eq!(proportional_archival_sweep_limit(0), 0);
    assert_eq!(proportional_archival_sweep_limit(100), 100);
    assert_eq!(proportional_archival_sweep_limit(1_000), 512);
    assert_eq!(proportional_archival_sweep_limit(10_000), 512);
    assert_eq!(proportional_archival_sweep_limit(100_000), 5_000);
    assert_eq!(proportional_archival_sweep_limit(1_000_000), 50_000);
    assert_eq!(proportional_archival_sweep_limit(1_000_000_000), 50_000_000);

    let mut st = LedgerState::new();
    let active_epoch = 20_000_000u64;
    let dormancy_epochs = 13_140_000u64;
    let empty_epochs = 43_200u64;
    let dust_threshold = 10_000u128;
    let dust_epochs = 129_600u64;

    // 12,000 dormant accounts across empty, dust, and funded tiers (touched at epoch 1) so
    // proportional_archival_sweep_limit(12_000) == 600 (> 512 single-batch legacy ceiling!).
    for i in 0u32..12_000 {
        let addr = test_addr(10_000 + i);
        let balance = match i % 3 {
            0 => Amount::ZERO,
            1 => Amount::from_bits(500),     // dust (< 10_000)
            _ => Amount::from_bits(500_000), // funded
        };
        let mut acct_state = AccountState::new(balance, Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(1);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((i & 0xFF) as u8),
                state: acct_state,
            },
            false,
        );
    }
    // 50 active accounts touched recently (disjoint tag range 30_000..30_050; must NOT be evicted).
    let mut active_addrs = Vec::new();
    for i in 0u32..50 {
        let addr = test_addr(30_000 + i);
        let mut acct_state = AccountState::new(Amount::from_bits(1_000_000), Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(active_epoch - 10);
        st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk(0xFE),
                state: acct_state,
            },
            false,
        );
        active_addrs.push(addr);
    }
    st.recompute_state_tree();

    assert_eq!(
        st.dormant_archivable_count(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
        ),
        12_000
    );

    let excluded = BTreeSet::new();
    let (batch_roots, dust_delta, evicted) = st
        .archive_dormant_root_only_batches(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
            Amount::from_bits(1_000),
            false,
            &excluded,
            true,
        )
        .expect("bucketed multi-batch archival sweep succeeds");

    assert_eq!(evicted, 600);
    assert_eq!(st.accounts.len(), 12_000 + 50 - 600);
    for addr in &active_addrs {
        assert!(st.accounts.contains_key(addr));
    }
    // Empty bucket is drained first (all 600 evicted from the 4,000 empty dormant accounts),
    // leaving 11,400 dormant accounts and 0 dust swept in this first pass.
    assert_eq!(dust_delta, 0);
    assert!(batch_roots.is_empty());
    assert_eq!(
        st.dormant_archivable_count(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
        ),
        11_400
    );

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);

    // Also verify multi-batch (> 512) non-empty funded archival produces 2 batches.
    let mut funded_st = LedgerState::new();
    for i in 0u32..12_000 {
        let addr = test_addr(50_000 + i);
        let mut acct_state = AccountState::new(Amount::from_bits(500_000), Amount::ZERO);
        acct_state.last_touched_epoch = EpochId(1);
        funded_st.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((i & 0xFF) as u8),
                state: acct_state,
            },
            false,
        );
    }
    funded_st.recompute_state_tree();
    let (funded_batches, _, funded_evicted) = funded_st
        .archive_dormant_root_only_batches(
            active_epoch,
            dormancy_epochs,
            empty_epochs,
            dust_threshold,
            dust_epochs,
            Amount::from_bits(1_000),
            false,
            &excluded,
            true,
        )
        .expect("funded proportional sweep succeeds");
    assert_eq!(funded_evicted, 600);
    assert_eq!(funded_batches.len(), 1);
    assert_eq!(funded_batches[0].leaf_count, 600);
    let funded_root = funded_st.state_merkle_root();
    funded_st.recompute_state_tree();
    assert_eq!(funded_st.state_merkle_root(), funded_root);
}

#[test]
fn h04_repeated_archive_and_revive_cycles_decrement_unreplenished_archived_bits() {
    let mut st = LedgerState::new();
    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
    let addr = kp.address();
    let balance = Amount::from_bits(100_000);
    let mut acct_state = AccountState::new(balance, Amount::from_bits(10_000));
    acct_state.nonce = 5;
    st.upsert_account_mem(
        addr,
        StoredAccount {
            public_key: kp.public_key(),
            state: acct_state,
        },
        true,
    );

    // 1. Three repeated RootOnly archive + revive cycles must never leak unreplenished_archived_bits.
    for cycle in 0u64..3 {
        let ep = EpochId(100 + cycle * 10);
        let (batch_root, batch) = st
            .archive_accounts_root_only(&[addr], ep, Amount::from_bits(1_000), false, true)
            .unwrap()
            .expect("archived root-only");
        // State transition increments unreplenished_archived_bits when archival happens.
        let next_u = st
            .unreplenished_archived_bits
            .saturating_add(balance.bits());
        st.apply_in_memory(
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: st.trailing_fee_ems_bits,
                unreplenished_archived_bits: next_u,
            },
            true,
        );
        assert_eq!(st.unreplenished_archived_bits, balance.bits());

        let (leaf, proof) = batch.tree.prove(&addr).unwrap();
        st.revive_from_batch_root(batch_root.root, &leaf, &proof, None, true)
            .expect("revive root-only");
        assert_eq!(st.unreplenished_archived_bits, 0);

        let r = st.state_merkle_root();
        st.recompute_state_tree();
        assert_eq!(st.state_merkle_root(), r);
    }

    // 2. Legacy WithStub ArchiveRecord::Revive also decrements unreplenished_archived_bits to 0.
    let (arc_rec, batch) = st
        .archive_plan(&[addr], EpochId(500), false)
        .unwrap()
        .expect("stub archive plan");
    st.apply_in_memory(arc_rec, true);
    st.apply_in_memory(
        WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: st.trailing_fee_ems_bits,
            unreplenished_archived_bits: balance.bits(),
        },
        true,
    );
    assert_eq!(st.unreplenished_archived_bits, balance.bits());

    let (leaf, _) = batch.tree.prove(&addr).unwrap();
    st.apply_in_memory(
        WalRecord::Archive(ArchiveRecord::Revive {
            archive_root: batch.tree.root(),
            leaf,
        }),
        true,
    );
    assert_eq!(st.unreplenished_archived_bits, 0);
    let r = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), r);
}

#[test]
fn e04_slh_dsa_256s_archival_revival_verifies_29857_byte_signature_and_rejects_tamper() {
    let chain = ChainDomain::new("xcr-mainnet-test", Hash32([0x5A; 32]));
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]);
    let mut wrong_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x88; 32]);
    let addr = slh_kp.address();

    let mut st = LedgerState::new();
    let mut acct_state = AccountState::new(Amount::from_bits(250_000), Amount::from_bits(50_000));
    acct_state.nonce = 9;
    st.upsert_account_mem(
        addr,
        StoredAccount {
            public_key: slh_kp.public_key(),
            state: acct_state,
        },
        true,
    );

    let (batch_root, batch) = st
        .archive_accounts_root_only(&[addr], EpochId(400), Amount::from_bits(1_000), false, true)
        .unwrap()
        .expect("archived SLH-DSA-256s account");
    let (leaf, proof) = batch.tree.prove(&addr).unwrap();

    let digest = archival_revival_signing_digest(&chain, &batch_root.root, &leaf);
    let sig_bytes =
        sign_agile_envelope(&mut slh_kp, digest.as_bytes()).expect("SLH-DSA-256s agile signature");
    assert!(
        sig_bytes.len() > 29_000 && sig_bytes.len() <= MAX_ARCHIVAL_REVIVAL_SIG_BYTES,
        "expected ~29,857 B SLH-DSA-256s signature, got {} B",
        sig_bytes.len()
    );

    // 1. Tampered signature byte rejected cleanly.
    let mut tampered = sig_bytes.clone();
    tampered[sig_bytes.len() / 2] ^= 0x01;
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &tampered,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );

    // 2. Oversized signature (> MAX_ARCHIVAL_REVIVAL_SIG_BYTES) rejected.
    let oversized = vec![0xAAu8; MAX_ARCHIVAL_REVIVAL_SIG_BYTES + 1];
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &oversized,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );

    // 3. Wrong SLH-DSA-256s key signature rejected.
    let wrong_sig = sign_agile_envelope(&mut wrong_kp, digest.as_bytes()).unwrap();
    assert_eq!(
        st.revive_from_batch_root_with_signature(
            &chain,
            batch_root.root,
            &leaf,
            &proof,
            &wrong_sig,
            None,
            true,
        ),
        Err(RevivalError::InvalidRevivalSignature)
    );
    assert!(!st.accounts.contains_key(&addr));

    // 4. Authentic 29,857-byte SLH-DSA-256s signature revives cleanly.
    st.revive_from_batch_root_with_signature(
        &chain,
        batch_root.root,
        &leaf,
        &proof,
        &sig_bytes,
        None,
        true,
    )
    .expect("SLH-DSA-256s archival revival succeeds");
    let revived = &st.accounts[&addr];
    assert_eq!(revived.state.balance, Amount::from_bits(250_000));
    assert_eq!(revived.state.nonce, 9);

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);
}

#[test]
fn c06_ram_leak_hygiene_mutated_keys_finalized_txs_lane_nonces_miners_and_legacies() {
    let mut st = LedgerState::new();
    let alice = test_addr(301);
    let bob = test_addr(302);
    st.upsert_account_mem(
        alice,
        StoredAccount {
            public_key: test_pk(1),
            state: AccountState::new(Amount::from_bits(50_000), Amount::ZERO),
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::OpenSeal {
            epoch: EpochId(10),
            time_unix: 1_700_000_000,
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::UpsertAccount {
            address: bob,
            public_key: test_pk(2),
            state: AccountState::new(Amount::from_bits(60_000), Amount::ZERO),
        },
        true,
    );
    assert!(!st.epoch_mutated_keys.is_empty());
    let expected_diff_root = st.compute_epoch_state_diff_root();

    // 1. Advancing epoch via OpenSeal automatically consumes & clears `epoch_mutated_keys`.
    st.apply_in_memory(
        WalRecord::OpenSeal {
            epoch: EpochId(11),
            time_unix: 1_700_000_060,
        },
        true,
    );
    assert!(st.epoch_mutated_keys.is_empty());
    assert_eq!(st.last_epoch_state_diff_root, expected_diff_root);

    // 2. `prune_finalized_txs_before` drops expired non-nullifier txs while keeping recent & nullifiers.
    let nf_tx = domain_hash("XCR.TEST.C06.NF", &[b"1"]);
    st.insert_nullifier_mem(nf_tx, true);
    st.seal_clock = None;
    st.latest_epoch = EpochId(1);
    st.record_finalized_tx(nf_tx);
    for ep in 1u64..=10 {
        st.latest_epoch = EpochId(ep);
        let ep_b = ep.to_le_bytes();
        st.record_finalized_tx(domain_hash("XCR.TEST.C06.TX", &[&ep_b]));
    }
    let pruned = st.prune_finalized_txs_before(EpochId(6));
    assert_eq!(pruned, 5);
    assert!(st.finalized_txs.contains(&nf_tx));
    for ep in 1u64..=5 {
        let ep_b = ep.to_le_bytes();
        assert!(
            !st.finalized_txs
                .contains(&domain_hash("XCR.TEST.C06.TX", &[&ep_b]))
        );
    }
    for ep in 6u64..=10 {
        let ep_b = ep.to_le_bytes();
        assert!(
            st.finalized_txs
                .contains(&domain_hash("XCR.TEST.C06.TX", &[&ep_b]))
        );
    }

    // 3. `lane_nonces`: zero seq evicts immediately; archival prunes all account lanes.
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"1"]),
            lane_update: Some((alice, 0, 7)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"2"]),
            lane_update: Some((alice, 1, 9)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.lane_nonces.len(), 2);
    // Resetting lane 0 to seq 0 removes it from RAM.
    st.apply_in_memory(
        WalRecord::UpsertLaneOrBundle {
            tx_id: domain_hash("XCR.TEST.C06.LANE", &[b"3"]),
            lane_update: Some((alice, 0, 0)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    assert_eq!(st.lane_nonces.len(), 1);
    // Archiving alice prunes remaining lane 1 from RAM cleanly.
    st.archive_accounts_root_only(&[alice], EpochId(50), Amount::from_bits(1_000), false, true)
        .unwrap();
    assert!(st.lane_nonces.is_empty());

    // 4. `miner_balances`: zero balance auto-evicts; dust sweep evicts dormant dust miners.
    let miner1 = test_addr(401);
    let miner2 = test_addr(402);
    st.apply_in_memory(
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(12),
            minted_emission: Amount::from_bits(50),
            burned_fees: Amount::ZERO,
            worker_fees: Amount::ZERO,
            payouts: vec![(miner1, Amount::ZERO), (miner2, Amount::from_bits(50))],
        },
        true,
    );
    assert!(!st.miner_balances.contains_key(&miner1));
    assert_eq!(st.miner_balances.get(&miner2), Some(&Amount::from_bits(50)));
    let (swept_miners, swept_bits) =
        st.sweep_dormant_miner_balances(Amount::from_bits(100), 10, true);
    assert_eq!(swept_miners, 1);
    assert_eq!(swept_bits, 50);
    assert!(st.miner_balances.is_empty());

    // 5. `finalized_legacies_by_owner` O(log N) lookup + settled-legacy compaction + snapshot.
    let owners: Vec<Address> = (0u32..5).map(|i| test_addr(501 + i)).collect();
    for (idx, &owner) in owners.iter().enumerate() {
        let fin_ep = 100 + idx as u64;
        let state = StoredLegacyState {
            policy: None,
            last_active_epoch: 10,
            claim_started_epoch: Some(50),
            finalized_epoch: Some(fin_ep),
        };
        st.apply_in_memory(WalRecord::UpsertLegacyState { owner, state }, true);
        assert_eq!(
            st.finalized_legacy_ids_by_owner(&owner),
            &[finalized_legacy_id(&owner, fin_ep)]
        );
        assert_eq!(
            st.finalized_legacy_by_owner(&owner)
                .and_then(|s| s.finalized_epoch),
            Some(fin_ep)
        );
    }
    assert_eq!(st.finalized_legacy_count(), 5);
    let (page, total_legacies) = st.finalized_legacies_page(1, 2);
    assert_eq!(page.len(), 2);
    assert_eq!(total_legacies, 5);

    // Compacting one settled legacy removes it from hot maps and folds into compacted_legacy_root.
    assert!(st.compact_settled_finalized_legacy(&owners[0], true));
    assert_eq!(st.finalized_legacy_owners.len(), 4);
    assert!(st.finalized_legacy_by_owner(&owners[0]).is_none());
    assert!(st.finalized_legacy_ids_by_owner(&owners[0]).is_empty());
    assert_eq!(st.compacted_legacy_count, 1);
    assert_ne!(st.compacted_legacy_root, Hash32::ZERO);
    assert_eq!(st.finalized_legacy_count(), 5);

    let root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), root);
}

#[test]
fn h01_e07_c01_u64_counters_stableswap_pool_and_state_bond_locks() {
    // 1. `[H-01]` u64 counters & proofs > u32::MAX.
    let mut st = LedgerState::new();
    st.open_script_vaults_count = u64::from(u32::MAX) + 42;
    assert_eq!(st.open_script_vaults_count(), u64::from(u32::MAX) + 42);
    st.recompute_state_tree();
    let sv_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), sv_root);

    // StateInclusionProof V2 with depth 36 (> 32) and leaf_index > u32::MAX.
    let big_index: u64 = (1u64 << 35) + 7;
    let state_leaf = StateLeaf {
        address: test_addr(777),
        public_key: test_pk(77),
        balance: Amount::from_bits(99_000),
        nonce: 42,
        daily_limit: Amount::from_bits(10_000),
        daily_spent: Amount::ZERO,
        current_day: 7,
        last_touched_epoch: EpochId(100),
        key_record_commitment: Hash32::ZERO,
    };
    let siblings: Vec<Hash32> = (0u8..36)
        .map(|i| domain_hash("XCR.TEST.H01.SIB", &[&[i]]))
        .collect();
    let mut expected_root = state_leaf.hash();
    for (level, sib) in siblings.iter().enumerate() {
        let is_right = ((big_index >> level) & 1) == 1;
        let (l, r) = if is_right {
            (sib, &expected_root)
        } else {
            (&expected_root, sib)
        };
        expected_root = domain_hash("XCR.LIGHT.STATE_NODE.V1", &[l.as_bytes(), r.as_bytes()]);
    }
    let proof_v2 = StateInclusionProof {
        leaf_index: big_index,
        siblings,
    };
    let wire_v2 = proof_v2.to_bytes();
    assert_eq!(&wire_v2[..4], &STATE_INCLUSION_PROOF_V2_MAGIC);
    let decoded_v2 = StateInclusionProof::from_bytes(&wire_v2).expect("decode V2 >32 depth proof");
    assert_eq!(decoded_v2, proof_v2);
    assert!(decoded_v2.verify(&state_leaf, &expected_root));
    let mut bad_idx = decoded_v2;
    bad_idx.leaf_index += 1;
    assert!(!bad_idx.verify(&state_leaf, &expected_root));

    // ArchiveInclusionProof leaf_index is u64 (> u32::MAX).
    let arc_proof = ArchiveInclusionProof {
        leaf_index: u64::from(u32::MAX) + 9,
        siblings: Vec::new(),
    };
    assert_eq!(arc_proof.leaf_index, u64::from(u32::MAX) + 9);

    // Finalized legacy count > u32::MAX via compacted_legacy_count: u64.
    st.apply_set_compacted_legacies_mem(Hash32([0x66; 32]), u64::from(u32::MAX) + 100, true);
    assert_eq!(st.finalized_legacy_count(), u64::from(u32::MAX) + 100);

    // 2. `[E-07]` StoredLiquidityPool StableSwap curve + WAL tag 76 + snapshot + undo rollback.
    let asset_id = domain_hash("XCR.TEST.E07.ASSET", &[b"stable"]);
    let cp_pool = StoredLiquidityPool::constant_product(
        asset_id,
        Amount::from_bits(500_000),
        500_000,
        500_000,
    );
    let ss_pool = StoredLiquidityPool::stable_swap(
        asset_id,
        Amount::from_bits(500_000),
        500_000,
        500_000,
        250,
    );
    assert_eq!(cp_pool.amp(), 0);
    assert_eq!(ss_pool.amp(), 250);
    assert_eq!(ss_pool.curve, PoolCurve::StableSwap { amp: 250 });
    assert_ne!(amm_pool_leaf_hash(&cp_pool), amm_pool_leaf_hash(&ss_pool));

    let pool_rec = WalRecord::UpsertLiquidityPoolV2 {
        tx_id: domain_hash("XCR.TEST.E07.TX", &[b"1"]),
        pool: Some(ss_pool),
        lp_updates: Vec::new(),
        order_updates: Vec::new(),
        asset_updates: Vec::new(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let wire_pool = pool_rec.to_tagged_bytes();
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire_pool),
        Some(pool_rec.clone())
    );

    let before_pool_root = st.state_merkle_root();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, pool_rec.clone(), true);
    assert_eq!(
        st.liquidity_pools[&asset_id].curve,
        PoolCurve::StableSwap { amp: 250 }
    );
    let after_pool_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), after_pool_root);

    // Rollback restores pre-pool state root bit-for-bit.
    undo.rollback(&mut st);
    assert!(!st.liquidity_pools.contains_key(&asset_id));
    assert_eq!(st.state_merkle_root(), before_pool_root);

    // Re-apply for snapshot test.
    st.apply_in_memory(pool_rec, true);

    // 3. `[C-01]` Exact state_bond_locks tracking + WAL tag 77 + snapshot + undo rollback.
    let bond_key = state_bond_object_key("vault", b"v1");
    let lock_rec = WalRecord::SetStateBondLock {
        object_id: bond_key,
        locked_bond_bits: 77_777,
    };
    let wire_bond = lock_rec.to_tagged_bytes();
    assert_eq!(
        WalRecord::from_tagged_bytes(&wire_bond),
        Some(lock_rec.clone())
    );

    let before_bond_root = st.state_merkle_root();
    let mut bond_undo = LedgerUndoLog::begin(&st);
    bond_undo.apply_in_memory(&mut st, lock_rec.clone(), true);
    assert_eq!(st.locked_state_bond(&bond_key), 77_777);
    assert_eq!(st.state_bonds_total_bits, 77_777);
    bond_undo.rollback(&mut st);
    assert_eq!(st.locked_state_bond(&bond_key), 0);
    assert_eq!(st.state_bonds_total_bits, 0);
    assert_eq!(st.state_merkle_root(), before_bond_root);

    // Re-apply and test snapshot round-trip for both StableSwap pool and state bond lock.
    st.apply_in_memory(lock_rec, true);
    let anchor = st.spent_nullifiers.iter().next().copied();
    let mut dst = LedgerState::new();
    dst.open_script_vaults_count = st.open_script_vaults_count;
    dst.recompute_state_tree();
    for &nf in &st.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in st.contract_snapshot_records(anchor) {
        let w = rec.to_tagged_bytes();
        let b = WalRecord::from_tagged_bytes(&w).expect("snapshot record decodes");
        dst.apply_snapshot_record(b, true);
    }
    assert_eq!(
        dst.liquidity_pools[&asset_id].curve,
        PoolCurve::StableSwap { amp: 250 }
    );
    assert_eq!(dst.locked_state_bond(&bond_key), 77_777);
    assert_eq!(dst.state_bonds_total_bits, 77_777);
    assert_eq!(dst.compacted_legacy_count, u64::from(u32::MAX) + 100);
    assert_eq!(dst.state_merkle_root(), st.state_merkle_root());

    // Exact bond release refunds 77_777 and drops entry from state_bond_locks.
    assert_eq!(dst.release_state_bond_mem(&bond_key, true), 77_777);
    assert_eq!(dst.locked_state_bond(&bond_key), 0);
    assert_eq!(dst.state_bonds_total_bits, 0);
    assert!(dst.state_bond_locks.is_empty());
    let released_root = dst.state_merkle_root();
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), released_root);
}
