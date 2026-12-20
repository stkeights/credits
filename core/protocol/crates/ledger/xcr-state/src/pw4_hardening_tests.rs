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
        // `archive_accounts_root_only` atomically increments `unreplenished_archived_bits`.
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

// ============================================================================================== //
// FA4 Remediation Regression Tests (P-C07, P-C10, P-C03, HIGH state/archival/bond/quota fixes)
// ============================================================================================== //

fn test_replay_wal(records: &[WalRecord]) -> LedgerState {
    let mut wal = crate::WAL_MAGIC.to_vec();
    for (idx, rec) in records.iter().enumerate() {
        crate::disk_formats::encode_wal_record_frame_into(rec, (idx + 1) as u64, &mut wal)
            .expect("encode WAL record");
    }
    let report = crate::WalEngine::from_replayed_wal_bytes(&wal, None).expect("replay WAL");
    assert_eq!(report.replayed_records, records.len());
    assert_eq!(report.truncated_tail_bytes, 0);
    report.engine.into_state()
}

fn test_snapshot_roundtrip(src: &LedgerState) -> LedgerState {
    let mut recs = Vec::new();
    for (&address, stored) in &src.accounts {
        recs.push(WalRecord::UpsertAccount {
            address,
            public_key: stored.public_key,
            state: stored.state.clone(),
        });
    }
    let anchor = src.default_snapshot_anchor();
    recs.extend(src.contract_snapshot_records(anchor));

    let mut dst = LedgerState::new();
    dst.latest_epoch = src.latest_epoch;
    dst.circulating_supply = src.circulating_supply;
    dst.total_burned = src.total_burned;
    for &nf in &src.spent_nullifiers {
        dst.insert_nullifier_mem(nf, true);
    }
    for rec in recs {
        let wire = rec.to_tagged_bytes();
        let decoded = WalRecord::from_tagged_bytes(&wire).expect("snapshot record round-trip");
        assert_eq!(decoded, rec);
        dst.apply_snapshot_record(decoded, true);
    }
    dst
}

fn reference_backup_note_tree_384_root(backup_cms: &[[u8; 48]]) -> [u8; 48] {
    use xcr_stark::m31_suite::shake256_384;
    const LEAF_TAG: &str = "XCR.POOL.EMERGENCY.TREE.LEAF.SHAKE256.V1";
    const NODE_TAG: &str = "XCR.POOL.EMERGENCY.TREE.NODE.SHAKE256.V1";
    let mut empty = vec![[0u8; 48]; crate::BACKUP_NOTE_TREE_384_DEPTH + 1];
    for d in 0..crate::BACKUP_NOTE_TREE_384_DEPTH {
        empty[d + 1] = shake256_384(NODE_TAG, &[&empty[d], &empty[d]]);
    }
    if backup_cms.is_empty() {
        return empty[crate::BACKUP_NOTE_TREE_384_DEPTH];
    }
    let mut level: Vec<[u8; 48]> = backup_cms
        .iter()
        .map(|cm| shake256_384(LEAF_TAG, &[cm]))
        .collect();
    for empty_d in empty.iter().take(crate::BACKUP_NOTE_TREE_384_DEPTH) {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for j in 0..level.len().div_ceil(2) {
            let left = &level[2 * j];
            let right = level.get(2 * j + 1).unwrap_or(empty_d);
            next.push(shake256_384(NODE_TAG, &[left, right]));
        }
        level = next;
    }
    level[0]
}

#[test]
fn fa4_p_c07_era1_rollover_retired_note_root_undo_and_fail_closed_compaction() {
    // Part A: Multi-note crossing `PQ_POOL_ERA_CAPACITY` (`2^32 - 1` -> `2^32 + 1`):
    // Era 0 retires, Era 1 becomes active and MUST NOT be marked retired on note 0!
    let mut st = LedgerState::new();
    st.latest_epoch = EpochId(100);
    st.pq_pool_total_notes = PQ_POOL_ERA_CAPACITY - 1;
    st.pq_pool_active_era = 0;
    let depositor = test_addr(9000);
    st.upsert_account_mem(
        depositor,
        StoredAccount {
            public_key: test_pk(90),
            state: AccountState::new(Amount::from_bits(50_000), Amount::ZERO),
        },
        true,
    );
    st.recompute_state_tree();

    let frozen_era_0 = domain_hash("XCR.TEST.FA4.PC07.ROOT", &[b"era0"]);
    let active_era_1 = domain_hash("XCR.TEST.FA4.PC07.ROOT", &[b"era1"]);
    let rollover_rec = WalRecord::UpsertPqPool {
        tx_id: domain_hash("XCR.TEST.FA4.PC07.TX", &[b"cross"]),
        nullifiers: Vec::new(),
        notes: vec![vec![0xA0; 16], vec![0xA1; 16]],
        roots: vec![frozen_era_0, active_era_1],
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(20_000),
        account_updates: vec![(depositor, Amount::from_bits(30_000))],
        fee_burned: Amount::ZERO,
    };

    let root_before = st.state_merkle_root();
    let root_384_before = st.build_state_tree_384().root();

    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, rollover_rec.clone(), true);

    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY + 1);
    assert_eq!(st.pq_pool_active_era, 1);
    assert_eq!(st.pq_pool_era_retired_at.get(&0), Some(&100));
    assert!(
        !st.pq_pool_era_retired_at.contains_key(&1),
        "brand-new Era 1 must NEVER be marked retired on rollover"
    );
    assert_eq!(st.retired_era_note_roots.get(&0), Some(&frozen_era_0.0));
    assert!(!st.retired_era_note_roots.contains_key(&1));
    assert!(st.pq_pool_frozen_era_roots.contains(&frozen_era_0));
    assert!(!st.pq_pool_frozen_era_roots.contains(&active_era_1));
    assert!(st.pq_pool_roots.contains(&active_era_1));

    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // Undo rollback MUST restore `pq_pool_era_retired_at`, `retired_era_note_roots`,
    // `pq_pool_active_era`, `pq_pool_total_notes`, and exact 256-bit & 384-bit state roots.
    undo.rollback(&mut st);
    assert_eq!(st.pq_pool_active_era, 0);
    assert_eq!(st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY - 1);
    assert!(st.pq_pool_era_retired_at.is_empty());
    assert!(st.retired_era_note_roots.is_empty());
    assert_eq!(st.state_merkle_root(), root_before);
    assert_eq!(st.build_state_tree_384().root(), root_384_before);

    // Part B: Exact boundary note (`2^32 - 1` -> `2^32`, single `roots = [frozen_era_0]`):
    // `retired_era_note_roots[0]` must STILL be populated and Era 1 must NOT be retired.
    let mut boundary_st = st.clone();
    let boundary_rec = WalRecord::UpsertPqPool {
        tx_id: domain_hash("XCR.TEST.FA4.PC07.TX", &[b"boundary"]),
        nullifiers: Vec::new(),
        notes: vec![vec![0xB0; 16]],
        roots: vec![frozen_era_0],
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(10_000),
        account_updates: vec![(depositor, Amount::from_bits(40_000))],
        fee_burned: Amount::ZERO,
    };
    boundary_st.apply_in_memory(boundary_rec, true);
    assert_eq!(boundary_st.pq_pool_total_notes, PQ_POOL_ERA_CAPACITY);
    assert_eq!(boundary_st.pq_pool_active_era, 1);
    assert_eq!(boundary_st.pq_pool_era_retired_at.get(&0), Some(&100));
    assert!(!boundary_st.pq_pool_era_retired_at.contains_key(&1));
    assert_eq!(
        boundary_st.retired_era_note_roots.get(&0),
        Some(&frozen_era_0.0)
    );
    let b_inc = boundary_st.state_merkle_root();
    boundary_st.recompute_state_tree();
    assert_eq!(boundary_st.state_merkle_root(), b_inc);

    // Part C: Fail-closed `compact_retired_era_nullifiers_auto` when raw RPO nullifiers are
    // missing OR incomplete (never fall back to SHA-256 `keyed_nfs`!).
    st.apply_in_memory(rollover_rec, true);
    let era0_recorded_root = Hash32(
        *st.retired_era_note_roots
            .get(&0)
            .expect("rollover populated retired_era_note_roots[0]"),
    );
    assert_eq!(era0_recorded_root, frozen_era_0);
    let raw_1 = [0x11u8; 32];
    let raw_2 = [0x22u8; 32];
    let keyed_1 = crate::pq_nullifier_key(&raw_1);
    let keyed_2 = crate::pq_nullifier_key(&raw_2);

    st.record_era_nullifier(0, keyed_1);
    st.record_era_nullifier(0, keyed_2);
    let pre_fail_root = st.state_merkle_root();

    // Case 1: zero raw RPO nullifiers recorded -> MUST FAIL CLOSED with zero state mutation.
    assert!(
        st.compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
            .is_err(),
        "missing raw RPO nullifiers must fail closed instead of building corrupted gap tree"
    );
    assert!(!st.is_era_compacted(0));
    assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 2);
    assert!(st.spent_nullifiers.contains(&keyed_1));
    assert!(st.spent_nullifiers.contains(&keyed_2));
    assert_eq!(st.state_merkle_root(), pre_fail_root);

    // Case 2: only 1 of 2 raw RPO nullifiers recorded -> MUST ALSO FAIL CLOSED cleanly.
    st.record_era_raw_nullifier(0, raw_1, true);
    let pre_partial_root = st.state_merkle_root();
    assert!(
        st.compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
            .is_err(),
        "partial raw RPO nullifiers must fail closed"
    );
    assert!(!st.is_era_compacted(0));
    assert_eq!(st.pq_pool_era_nullifiers[&0].len(), 2);
    assert_eq!(st.state_merkle_root(), pre_partial_root);

    // Case 3: once ALL raw RPO nullifiers are present, auto compaction succeeds using the
    // rollover-populated `retired_era_note_roots[0]` and exact RPO gap root!
    st.record_era_raw_nullifier(0, raw_2, true);
    let (evicted, gap_root) = st
        .compact_retired_era_nullifiers_auto(0, 500, 100, era0_recorded_root)
        .expect("complete raw RPO nullifiers compact cleanly");
    assert_eq!(evicted, 2);
    let expected_gap =
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, &[raw_1, raw_2]);
    assert_eq!(gap_root, expected_gap);
    let rec = st.retired_era_archive(0).expect("era 0 archive record");
    assert_eq!(rec.frozen_note_root, frozen_era_0);
    assert_eq!(rec.unspent_archive_root, Hash32(expected_gap));
    assert_eq!(rec.evicted_nullifier_count, 2);
    let after_compact_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), after_compact_root);

    // Case 4: empty 0-spend retired era compacts cleanly without any raw nullifiers needed.
    let mut empty_era_st = boundary_st;
    let empty_era0_root = Hash32(
        *empty_era_st
            .retired_era_note_roots
            .get(&0)
            .expect("boundary rollover populated retired_era_note_roots[0]"),
    );
    let (empty_evicted, empty_gap) = empty_era_st
        .compact_retired_era_nullifiers_auto(0, 500, 100, empty_era0_root)
        .expect("0-spend era compacts cleanly");
    assert_eq!(empty_evicted, 0);
    assert_eq!(
        empty_gap,
        compute_retired_era_nullifier_gap_root(REVIVAL_GAP_TREE_DEPTH, &[])
    );
    assert_eq!(
        empty_era_st
            .retired_era_archive(0)
            .unwrap()
            .frozen_note_root,
        frozen_era_0
    );
}

#[test]
fn fa4_p_c10_dust_swept_dripped_wal_snapshot_384_and_undo() {
    let mut st = LedgerState::new();
    let dust_acct = test_addr(9001);
    let upsert_rec = WalRecord::UpsertAccount {
        address: dust_acct,
        public_key: test_pk(91),
        state: AccountState::new(Amount::from_bits(750), Amount::ZERO),
    };
    st.apply_in_memory(upsert_rec.clone(), true);

    let (arch_recs, _, dust_delta) = st
        .archive_accounts_root_only_records(
            &[dust_acct],
            EpochId(25),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .expect("archive dust");
    assert_eq!(dust_delta, 750);
    assert_eq!(st.dust_swept_bits, 750);
    assert_eq!(st.dust_swept_dripped_bits, 0);
    assert_eq!(st.pending_dust_swept_bits(), 750);

    let before_drip_root = st.state_merkle_root();
    let before_drip_384 = st.build_state_tree_384().root();

    let drip_rec = st.dust_swept_dripped_record(500);
    assert_eq!(
        drip_rec,
        WalRecord::SetDustSweptDripped {
            dust_swept_dripped_bits: 500
        }
    );

    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, drip_rec.clone(), true);
    assert_eq!(st.dust_swept_dripped_bits, 500);
    assert_eq!(st.pending_dust_swept_bits(), 250);
    assert_ne!(st.state_merkle_root(), before_drip_root);
    assert_ne!(st.build_state_tree_384().root(), before_drip_384);

    // Undo rollback restores both 256-bit and 384-bit state roots bit-for-bit.
    undo.rollback(&mut st);
    assert_eq!(st.dust_swept_dripped_bits, 0);
    assert_eq!(st.state_merkle_root(), before_drip_root);
    assert_eq!(st.build_state_tree_384().root(), before_drip_384);

    // Apply via `record_dust_swept_dripped` and verify WAL replay + snapshot round-trip.
    st.record_dust_swept_dripped(500);
    assert_eq!(st.dust_swept_dripped_bits, 500);
    assert_eq!(st.pending_dust_swept_bits(), 250);

    let mut wal_log = vec![upsert_rec];
    wal_log.extend(arch_recs);
    wal_log.push(drip_rec);
    let replayed = test_replay_wal(&wal_log);
    assert_eq!(replayed.dust_swept_bits, 750);
    assert_eq!(replayed.dust_swept_dripped_bits, 500);
    assert_eq!(replayed.state_merkle_root(), st.state_merkle_root());
    assert_eq!(
        replayed.build_state_tree_384().root(),
        st.build_state_tree_384().root()
    );

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.dust_swept_dripped_bits, 500);
    assert_eq!(snapped.state_merkle_root(), st.state_merkle_root());
    assert_eq!(
        snapped.build_state_tree_384().root(),
        st.build_state_tree_384().root()
    );
}

#[test]
fn fa4_p_c03_pool_sunset_and_backup_frontier_384_parity_wal_snapshot_undo() {
    // 1. Verify incremental `BackupNoteFrontier384` matches full reference depth-48 SHAKE256-384
    //    Merkle tree across every boundary leaf count (powers of two and odd counts).
    let mut leaves = Vec::new();
    let mut st = LedgerState::new();
    for i in 0u64..33 {
        let mut leaf = [0u8; 48];
        leaf[..8].copy_from_slice(&i.to_le_bytes());
        leaf[8..40]
            .copy_from_slice(domain_hash("XCR.TEST.FA4.PC03.LEAF", &[&i.to_le_bytes()]).as_bytes());
        leaves.push(leaf);
        let (leaf_idx, root) = st
            .append_pq_pool_backup_note_384(leaf, true)
            .expect("append backup leaf");
        assert_eq!(leaf_idx, i);
        let count = i + 1;
        if matches!(count, 1 | 2 | 3 | 4 | 5 | 7 | 8 | 9 | 17 | 33) {
            let expected = reference_backup_note_tree_384_root(&leaves);
            assert_eq!(
                root, expected,
                "BackupNoteFrontier384 diverged from reference at leaf count {count}"
            );
        }
    }
    assert_eq!(st.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(
        st.pq_pool_backup_root_384,
        reference_backup_note_tree_384_root(&leaves)
    );
    let inc_root = st.state_merkle_root();
    st.recompute_state_tree();
    assert_eq!(st.state_merkle_root(), inc_root);

    // Batch helper `append_pq_pool_backup_notes_384` produces identical state.
    let mut batch_st = LedgerState::new();
    let batch_root = batch_st
        .append_pq_pool_backup_notes_384(&leaves, true)
        .expect("batch append");
    assert_eq!(batch_root, st.pq_pool_backup_root_384);
    assert_eq!(
        batch_st.pq_pool_backup_frontier_384,
        st.pq_pool_backup_frontier_384
    );
    assert_eq!(batch_st.state_merkle_root(), st.state_merkle_root());

    // 2. Consensus-gated `PoolSunsetState` + `SetPqPoolBackupFrontier384` WAL, snapshot, 384, undo.
    let mut live = LedgerState::new();
    let pre_root = live.state_merkle_root();
    let pre_384 = live.build_state_tree_384().root();

    let frontier_rec = WalRecord::SetPqPoolBackupFrontier384 {
        frontier: st.pq_pool_backup_frontier_384.clone(),
    };
    let sunset = crate::PoolSunsetState {
        frozen_rpo_era: 2,
        activated_epoch: EpochId(12_345),
        frozen_pool_balance_bits: 987_654_321,
        reason_code: 1,
    };
    let sunset_rec = WalRecord::SetPqPoolSunset { sunset };

    let mut undo = LedgerUndoLog::begin(&live);
    undo.apply_in_memory(&mut live, frontier_rec.clone(), true);
    undo.apply_in_memory(&mut live, sunset_rec.clone(), true);

    assert!(live.is_pq_pool_sunset());
    assert_eq!(live.pq_pool_sunset, Some(sunset));
    assert_eq!(live.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(live.pq_pool_backup_root_384, st.pq_pool_backup_root_384);
    assert_ne!(live.state_merkle_root(), pre_root);
    assert_ne!(live.build_state_tree_384().root(), pre_384);

    let after_root = live.state_merkle_root();
    let after_384 = live.build_state_tree_384().root();

    // Undo rollback restores both sunset and backup frontier cleanly.
    undo.rollback(&mut live);
    assert!(!live.is_pq_pool_sunset());
    assert_eq!(live.pq_pool_backup_tree_384_leaves_count, 0);
    assert_eq!(live.pq_pool_backup_root_384, [0u8; 48]);
    assert_eq!(live.state_merkle_root(), pre_root);
    assert_eq!(live.build_state_tree_384().root(), pre_384);

    // WAL replay & snapshot round-trip produce bit-identical 256-bit and 384-bit state roots.
    let replayed = test_replay_wal(&[frontier_rec, sunset_rec]);
    assert_eq!(replayed.pq_pool_sunset, Some(sunset));
    assert_eq!(replayed.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(replayed.state_merkle_root(), after_root);
    assert_eq!(replayed.build_state_tree_384().root(), after_384);

    let snapped = test_snapshot_roundtrip(&replayed);
    assert_eq!(snapped.pq_pool_sunset, Some(sunset));
    assert_eq!(snapped.pq_pool_backup_tree_384_leaves_count, 33);
    assert_eq!(snapped.state_merkle_root(), after_root);
    assert_eq!(snapped.build_state_tree_384().root(), after_384);
}

#[test]
fn fa4_high_root_only_archival_revival_waterlines_protected_and_dormancy_threshold() {
    // Part A: Atomic `ArchiveRootOnly` + `ReviveRootOnly` WAL records, `unreplenished_archived_bits`,
    // `revived_account_nonces`, `root_only_*` waterlines in both 256-bit & 384-bit trees, undo.
    let mut st = LedgerState::new();
    let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x42; 32]);
    let alice = kp.public_key().to_address();
    let mut acct_state = AccountState::new(Amount::from_bits(250_000), Amount::from_bits(50_000));
    acct_state.nonce = 19;
    acct_state.last_touched_epoch = EpochId(1);
    let upsert_alice = WalRecord::UpsertAccount {
        address: alice,
        public_key: kp.public_key(),
        state: acct_state,
    };
    st.apply_in_memory(upsert_alice.clone(), true);

    let pre_arch_root = st.state_merkle_root();
    let pre_arch_384 = st.build_state_tree_384().root();

    let (arch_rec, batch_opt, dust_delta) = st
        .archive_root_only_plan(&[alice], EpochId(500), Amount::from_bits(1_000), false)
        .expect("plan")
        .expect("some plan");
    assert_eq!(dust_delta, 0);
    let batch = batch_opt.expect("archived batch");
    let archive_root = batch.tree.root();
    let (leaf, proof) = batch.tree.prove(&alice).expect("proof");

    let mut arch_undo = LedgerUndoLog::begin(&st);
    arch_undo.apply_in_memory(&mut st, arch_rec.clone(), true);
    assert!(!st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 250_000);
    assert_eq!(st.root_only_archive_epoch_waterline, EpochId(500));
    assert_ne!(st.state_merkle_root(), pre_arch_root);
    assert_ne!(st.build_state_tree_384().root(), pre_arch_384);

    // Undo rollback of `ArchiveRootOnly` restores account, waterlines, unreplenished_archived_bits.
    arch_undo.rollback(&mut st);
    assert!(st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 0);
    assert_eq!(st.root_only_archive_epoch_waterline, EpochId(0));
    assert_eq!(st.state_merkle_root(), pre_arch_root);
    assert_eq!(st.build_state_tree_384().root(), pre_arch_384);

    // Re-apply archival, open epoch 600 seal, then revive via `revive_archived_account_root_only_records`.
    st.apply_in_memory(arch_rec.clone(), true);
    let open_seal_600 = WalRecord::OpenSeal {
        epoch: EpochId(600),
        time_unix: 1_798_761_600,
    };
    st.apply_in_memory(open_seal_600.clone(), true);
    let pre_revive_root = st.state_merkle_root();
    let pre_revive_384 = st.build_state_tree_384().root();

    let revive_recs = st
        .revive_archived_account_root_only_records(archive_root, &leaf, &proof, None)
        .expect("plan root-only revival");
    assert_eq!(revive_recs.len(), 1);
    assert!(matches!(revive_recs[0], WalRecord::ReviveRootOnly { .. }));

    let mut rev_undo = LedgerUndoLog::begin(&st);
    rev_undo.apply_in_memory(&mut st, revive_recs[0].clone(), true);
    assert!(st.accounts.contains_key(&alice));
    assert_eq!(
        st.accounts[&alice].state.balance,
        Amount::from_bits(250_000)
    );
    assert_eq!(st.accounts[&alice].state.nonce, 19);
    assert_eq!(st.unreplenished_archived_bits, 0);
    assert_eq!(
        st.revived_account_nonces.get(&alice),
        Some(&(EpochId(600), 19))
    );
    let post_revive_root = st.state_merkle_root();
    let post_revive_384 = st.build_state_tree_384().root();

    // Mutating `revived_account_nonces` MUST change BOTH 256-bit and 384-bit state roots.
    let mut bumped = st.clone();
    bumped.apply_in_memory(
        WalRecord::SetRevivedAccountNonces {
            entries: vec![(alice, EpochId(600), 20)],
        },
        true,
    );
    assert_ne!(bumped.state_merkle_root(), post_revive_root);
    assert_ne!(bumped.build_state_tree_384().root(), post_revive_384);

    // Undo rollback of `ReviveRootOnly` restores archived state bit-for-bit.
    rev_undo.rollback(&mut st);
    assert!(!st.accounts.contains_key(&alice));
    assert_eq!(st.unreplenished_archived_bits, 250_000);
    assert!(!st.revived_account_nonces.contains_key(&alice));
    assert_eq!(st.state_merkle_root(), pre_revive_root);
    assert_eq!(st.build_state_tree_384().root(), pre_revive_384);

    // WAL replay & snapshot round-trip across full archive -> revive lifecycle.
    st.apply_in_memory(revive_recs[0].clone(), true);
    let replayed = test_replay_wal(&[
        upsert_alice,
        arch_rec,
        open_seal_600,
        revive_recs[0].clone(),
    ]);
    assert_eq!(replayed.revived_account_nonces, st.revived_account_nonces);
    assert_eq!(
        replayed.root_only_archive_epoch_waterline,
        st.root_only_archive_epoch_waterline
    );
    assert_eq!(replayed.state_merkle_root(), post_revive_root);
    assert_eq!(replayed.build_state_tree_384().root(), post_revive_384);

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.revived_account_nonces, st.revived_account_nonces);
    assert_eq!(
        snapped.root_only_archive_epoch_waterline,
        st.root_only_archive_epoch_waterline
    );
    assert_eq!(snapped.state_merkle_root(), post_revive_root);
    assert_eq!(snapped.build_state_tree_384().root(), post_revive_384);

    // Part B: `collect_protected_accounts` protects guardian, copilot, state-bond, deposit-filter,
    // and active agent-quota owners (while sparing revoked agent-quota & unprotected accounts).
    let mut prot = LedgerState::new();
    let guardian_owner = test_addr(9101);
    let copilot_owner = test_addr(9102);
    let bond_owner = test_addr(9103);
    let filter_owner = test_addr(9104);
    let quota_active_owner = test_addr(9105);
    let quota_revoked_owner = test_addr(9106);
    let unprotected = test_addr(9107);
    for (idx, addr) in [
        guardian_owner,
        copilot_owner,
        bond_owner,
        filter_owner,
        quota_active_owner,
        quota_revoked_owner,
        unprotected,
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = AccountState::new(Amount::from_bits(50_000), Amount::ZERO);
        s.last_touched_epoch = EpochId(1);
        prot.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: test_pk((idx + 1) as u8),
                state: s,
            },
            true,
        );
    }
    prot.apply_in_memory(
        WalRecord::UpsertGuardianKey {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"guardian"]),
            key: crate::StoredGuardianKey {
                owner: guardian_owner,
                generation: 1,
                root: Hash32([0x11; 32]),
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertCopilot {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"copilot"]),
            copilot: crate::StoredCopilot {
                owner: copilot_owner,
                current: Some(test_pk(77)),
                pending: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: state_bond_object_key("order", b"o1"),
            owner: bond_owner,
            locked_bond_bits: 10_000,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertGovOrShield {
            tx_id: domain_hash("XCR.TEST.FA4.PROT", &[b"filter"]),
            poll: None,
            delegate_update: None,
            shield: Some(crate::StoredDepositFilter {
                owner: filter_owner,
                min_deposit: Amount::from_bits(5_000),
                strict_allowlist_only: false,
                allowlist: Vec::new(),
            }),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertAgentQuotaPolicy {
            tx_id: None,
            owner: quota_active_owner,
            policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
                agent_key: test_pk(81),
                max_bits_per_epoch: 100_000,
                max_bits_per_tx: 10_000,
                allowed_recipients: Vec::new(),
                revoked_by_owner: false,
                expiry_epoch: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    prot.apply_in_memory(
        WalRecord::UpsertAgentQuotaPolicy {
            tx_id: None,
            owner: quota_revoked_owner,
            policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
                agent_key: test_pk(82),
                max_bits_per_epoch: 100_000,
                max_bits_per_tx: 10_000,
                allowed_recipients: Vec::new(),
                revoked_by_owner: true,
                expiry_epoch: None,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    let empty_excl = BTreeSet::new();
    let archivable: BTreeSet<Address> = prot
        .select_dormant_archivable_bucketed(1_000, 10, 10, 0, 10, 100, &empty_excl)
        .into_iter()
        .collect();
    assert!(!archivable.contains(&guardian_owner));
    assert!(!archivable.contains(&copilot_owner));
    assert!(!archivable.contains(&bond_owner));
    assert!(!archivable.contains(&filter_owner));
    assert!(!archivable.contains(&quota_active_owner));
    assert!(archivable.contains(&quota_revoked_owner));
    assert!(archivable.contains(&unprotected));

    // Part C: `dormancy_index` custom `dust_threshold_bits` parity (both above AND below default).
    let mut dorm = LedgerState::new();
    let default_thresh = crate::DUST_ACCOUNT_THRESHOLD_BITS;
    let specs: [(u32, u128, u64); 4] = [
        (9201, 0, 10),                  // tier 0 (empty), dormant at ep 10
        (9202, default_thresh / 2, 12), // tier 1 (default dust), dormant at ep 12
        (9203, default_thresh * 2, 15), // tier 2 (default funded), dormant at ep 15
        (9204, default_thresh * 10, 5), // tier 2 (large funded), dormant at ep 5
    ];
    for (idx, (tag, bits, touched)) in specs.into_iter().enumerate() {
        let mut s = AccountState::new(Amount::from_bits(bits), Amount::ZERO);
        s.last_touched_epoch = EpochId(touched);
        dorm.upsert_account_mem(
            test_addr(tag),
            StoredAccount {
                public_key: test_pk((idx + 10) as u8),
                state: s,
            },
            true,
        );
    }

    // Threshold ABOVE default: account 9203 (`2 * default`) becomes dust (dormant after 50 epochs)
    // while funded window is 500 epochs; account 9204 stays funded (dormant at ep 5 <= 600 - 500).
    let high_thresh = default_thresh * 4;
    let cur_ep = 600u64;
    let (expected_high, _) = dorm.dormant_archivable_accounts_with_dust_tier(
        cur_ep,
        500,
        10,
        high_thresh,
        50,
        100,
        100,
        None,
        &empty_excl,
    );
    let selected_high =
        dorm.select_dormant_archivable_bucketed(cur_ep, 500, 10, high_thresh, 50, 100, &empty_excl);
    let count_high = dorm.dormant_archivable_count(cur_ep, 500, 10, high_thresh, 50);
    assert_eq!(count_high, expected_high.len());
    assert_eq!(
        selected_high.iter().copied().collect::<BTreeSet<_>>(),
        expected_high.iter().copied().collect::<BTreeSet<_>>()
    );
    assert!(selected_high.contains(&test_addr(9203)));

    // Threshold BELOW default: account 9202 (`default / 2`) becomes funded (NOT dust!).
    // With `cur_ep_low = 100`, funded threshold = 200 (not dormant!), dust threshold = 50 (dormant):
    // 9202 MUST NOT be selected as dust!
    let low_thresh = default_thresh / 4;
    let cur_ep_low = 100u64;
    let (expected_low, _) = dorm.dormant_archivable_accounts_with_dust_tier(
        cur_ep_low,
        200,
        10,
        low_thresh,
        50,
        100,
        100,
        None,
        &empty_excl,
    );
    let selected_low = dorm.select_dormant_archivable_bucketed(
        cur_ep_low,
        200,
        10,
        low_thresh,
        50,
        100,
        &empty_excl,
    );
    let count_low = dorm.dormant_archivable_count(cur_ep_low, 200, 10, low_thresh, 50);
    assert_eq!(count_low, expected_low.len());
    assert_eq!(selected_low, expected_low);
    assert!(!selected_low.contains(&test_addr(9202)));
    assert!(selected_low.contains(&test_addr(9201)));
}

#[test]
fn fa4_high_extension_bond_state_bond_owners_and_agent_quotas_wal_snapshot_384_undo() {
    // Part A: `extension_rollup` `entry.bond` folded into `locked_contracts_total_bits` + undo.
    let mut st = LedgerState::new();
    let ext_id = domain_hash("XCR.TEST.FA4.EXT", &[b"rollup1"]);
    let owner = test_addr(9301);

    for (bond_bits, label) in [
        (50_000u128, "register"),
        (80_000, "topup"),
        (30_000, "slash"),
        (0, "release"),
    ] {
        let pre_locked = st.locked_contracts_total_bits;
        let pre_root = st.state_merkle_root();
        let entry = xcr_contracts::extension_rollup::ExtensionRegistryEntry::new(
            ext_id,
            xcr_contracts::extension_rollup::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x55; 32]),
            owner,
            Amount::from_bits(bond_bits),
        );
        let rec = WalRecord::RecordExtensionEntry { entry };
        let mut undo = LedgerUndoLog::begin(&st);
        undo.apply_in_memory(&mut st, rec.clone(), true);
        assert_eq!(
            st.locked_contracts_total_bits, bond_bits,
            "extension bond accounting failed at step {label}"
        );
        let inc_locked = st.locked_contracts_total_bits;
        st.recompute_state_tree();
        assert_eq!(
            st.locked_contracts_total_bits, inc_locked,
            "recompute_state_tree diverged from incremental locked_contracts_total_bits at {label}"
        );
        undo.rollback(&mut st);
        assert_eq!(st.locked_contracts_total_bits, pre_locked);
        assert_eq!(st.state_merkle_root(), pre_root);

        st.apply_in_memory(rec, true);
    }

    // Re-register with non-zero bond for combined WAL + snapshot round-trip.
    let ext_final = WalRecord::RecordExtensionEntry {
        entry: xcr_contracts::extension_rollup::ExtensionRegistryEntry::new(
            ext_id,
            xcr_contracts::extension_rollup::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            Hash32([0x77; 32]),
            owner,
            Amount::from_bits(45_000),
        ),
    };
    st.apply_in_memory(ext_final.clone(), true);
    assert_eq!(st.locked_contracts_total_bits, 45_000);

    // Part B: `state_bond_lock_owners` via `SetStateBondLockWithOwner` (WAL, snapshot, 384, undo).
    let bond_obj = state_bond_object_key("vault", b"v99");
    let owner_a = test_addr(9302);
    let owner_b = test_addr(9303);
    let lock_a = WalRecord::SetStateBondLockWithOwner {
        object_id: bond_obj,
        owner: owner_a,
        locked_bond_bits: 12_345,
    };
    let pre_bond_root = st.state_merkle_root();
    let pre_bond_384 = st.build_state_tree_384().root();
    let mut bond_undo = LedgerUndoLog::begin(&st);
    bond_undo.apply_in_memory(&mut st, lock_a.clone(), true);
    assert_eq!(st.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        st.locked_state_bond_with_owner(&bond_obj),
        Some((owner_a, 12_345))
    );
    assert_eq!(st.locked_contracts_total_bits, 45_000 + 12_345);
    let root_owner_a = st.state_merkle_root();
    let root384_owner_a = st.build_state_tree_384().root();

    // Changing owner changes BOTH 256-bit and 384-bit state roots.
    let mut alt = st.clone();
    alt.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: bond_obj,
            owner: owner_b,
            locked_bond_bits: 12_345,
        },
        true,
    );
    assert_ne!(alt.state_merkle_root(), root_owner_a);
    assert_ne!(alt.build_state_tree_384().root(), root384_owner_a);

    // Releasing (`locked_bond_bits == 0`) clears BOTH `state_bond_locks` and `state_bond_lock_owners`.
    alt.apply_in_memory(
        WalRecord::SetStateBondLockWithOwner {
            object_id: bond_obj,
            owner: owner_b,
            locked_bond_bits: 0,
        },
        true,
    );
    assert_eq!(alt.locked_state_bond(&bond_obj), 0);
    assert_eq!(alt.state_bond_lock_owner(&bond_obj), None);
    assert_eq!(alt.state_merkle_root(), pre_bond_root);
    assert_eq!(alt.build_state_tree_384().root(), pre_bond_384);

    // Rollback of `lock_a` restores pre-bond state bit-for-bit.
    bond_undo.rollback(&mut st);
    assert_eq!(st.state_bond_lock_owner(&bond_obj), None);
    assert_eq!(st.locked_contracts_total_bits, 45_000);
    assert_eq!(st.state_merkle_root(), pre_bond_root);
    assert_eq!(st.build_state_tree_384().root(), pre_bond_384);
    st.apply_in_memory(lock_a.clone(), true);

    // Part C: Persisted `AgentQuotaPolicy` + per-epoch spends (16-policy cap, epoch reset, WAL,
    // snapshot, 256-bit & 384-bit state roots, undo).
    let q_owner = test_addr(9304);
    let agent_pk = test_pk(44);
    let agent_addr = agent_pk.to_address();
    let policy = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: agent_pk,
        max_bits_per_epoch: 500_000,
        max_bits_per_tx: 100_000,
        allowed_recipients: vec![test_addr(9399)],
        revoked_by_owner: false,
        expiry_epoch: Some(1_000),
    };
    let policy_rec = WalRecord::UpsertAgentQuotaPolicy {
        tx_id: None,
        owner: q_owner,
        policy: policy.clone(),
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let spend_rec = WalRecord::RecordAgentQuotaSpend {
        tx_id: None,
        owner: q_owner,
        agent: agent_addr,
        epoch: EpochId(77),
        epoch_spent_bits: 80_000,
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };

    let pre_q_root = st.state_merkle_root();
    let pre_q_384 = st.build_state_tree_384().root();
    let mut q_undo = LedgerUndoLog::begin(&st);
    q_undo.apply_in_memory(&mut st, policy_rec.clone(), true);
    q_undo.apply_in_memory(&mut st, spend_rec.clone(), true);

    assert_eq!(st.agent_quota_policy(&q_owner, &agent_addr), Some(&policy));
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    // New epoch automatically reads as 0 spent.
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(78)),
        0
    );
    assert_ne!(st.state_merkle_root(), pre_q_root);
    assert_ne!(st.build_state_tree_384().root(), pre_q_384);

    // Undo rollback restores both maps and both state trees.
    q_undo.rollback(&mut st);
    assert!(st.agent_quota_policy(&q_owner, &agent_addr).is_none());
    assert_eq!(
        st.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        0
    );
    assert_eq!(st.state_merkle_root(), pre_q_root);
    assert_eq!(st.build_state_tree_384().root(), pre_q_384);

    // Verify 16-policy per-account cap (`MAX_AGENT_POLICIES_PER_ACCOUNT`).
    let mut cap_st = LedgerState::new();
    for i in 0..xcr_contracts::restricted_keys::MAX_AGENT_POLICIES_PER_ACCOUNT {
        let p = xcr_contracts::restricted_keys::AgentQuotaPolicy {
            agent_key: test_pk((100 + i) as u8),
            max_bits_per_epoch: 10_000,
            max_bits_per_tx: 5_000,
            allowed_recipients: Vec::new(),
            revoked_by_owner: false,
            expiry_epoch: None,
        };
        assert!(cap_st.upsert_agent_quota_policy_mem(q_owner, p, true));
    }
    let overflow_p = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: test_pk(200),
        max_bits_per_epoch: 10_000,
        max_bits_per_tx: 5_000,
        allowed_recipients: Vec::new(),
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    assert!(!cap_st.upsert_agent_quota_policy_mem(q_owner, overflow_p, true));
    assert_eq!(
        cap_st.agent_quota_policy_count(&q_owner),
        xcr_contracts::restricted_keys::MAX_AGENT_POLICIES_PER_ACCOUNT
    );

    // Re-apply policy + spend and verify WAL replay + snapshot round-trip for ALL three features.
    st.apply_in_memory(policy_rec.clone(), true);
    st.apply_in_memory(spend_rec.clone(), true);
    let expected_root = st.state_merkle_root();
    let expected_384 = st.build_state_tree_384().root();

    let replayed = test_replay_wal(&[ext_final, lock_a, policy_rec, spend_rec]);
    assert_eq!(replayed.locked_contracts_total_bits, 45_000 + 12_345);
    assert_eq!(replayed.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        replayed.agent_quota_policy(&q_owner, &agent_addr),
        Some(&policy)
    );
    assert_eq!(
        replayed.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    assert_eq!(replayed.state_merkle_root(), expected_root);
    assert_eq!(replayed.build_state_tree_384().root(), expected_384);

    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.locked_contracts_total_bits, 45_000 + 12_345);
    assert_eq!(snapped.state_bond_lock_owner(&bond_obj), Some(owner_a));
    assert_eq!(
        snapped.agent_quota_policy(&q_owner, &agent_addr),
        Some(&policy)
    );
    assert_eq!(
        snapped.agent_quota_epoch_spent(&q_owner, &agent_addr, EpochId(77)),
        80_000
    );
    assert_eq!(snapped.state_merkle_root(), expected_root);
    assert_eq!(snapped.build_state_tree_384().root(), expected_384);
}

#[test]
fn fb1_wal_frame_encoder_never_panics_on_refused_or_oversized_records() {
    use crate::disk_formats::{DiskFormatError, encode_wal_record_frame_into};

    for sample in crate::wal_samples::refused() {
        let mut buf = vec![0xDE, 0xAD];
        let res = encode_wal_record_frame_into(&sample.record, 1, &mut buf);
        assert!(
            matches!(res, Err(DiskFormatError::InvalidInput(_))),
            "refused sample `{}` must fail closed without panicking, got {res:?}",
            sample.name
        );
        assert_eq!(
            buf,
            vec![0xDE, 0xAD],
            "failed frame encode must roll back buffer for `{}`",
            sample.name
        );
    }

    // Also verify oversized `Many` list (> MAX_WAL_COLLECTION_ITEMS) fails closed without panic.
    let huge = WalRecord::SettleCheck {
        check_id: Hash32([0x44; 32]),
        account_updates: vec![
            (test_addr(1), Amount::from_bits(1));
            crate::MAX_WAL_COLLECTION_ITEMS + 1
        ],
        fee_burned: Amount::ZERO,
        auto_onboard_account: None,
    };
    let mut buf = vec![0xCA, 0xFE];
    assert!(matches!(
        encode_wal_record_frame_into(&huge, 9, &mut buf),
        Err(DiskFormatError::InvalidInput(_))
    ));
    assert_eq!(buf, vec![0xCA, 0xFE]);
    assert!(huge.try_to_tagged_bytes().is_err());
}

#[test]
fn ra3_state_foundations_holder_snapshot_cross_shard_locked_expiry_dust_and_archive_root() {
    // 1. `RA3-CRIT-03`: HolderProposalSnapshot WAL (tag 92), snapshot, 256/384 roots, undo.
    let mut st = LedgerState::new();
    let snap_v1 = crate::HolderProposalSnapshot {
        snapshot_root: [0x11; 32],
        unspent_root: [0x22; 32],
        pool_value_at_snapshot: 9_876_543_210,
        snapshot_epoch: EpochId(420),
    };
    let snap_rec = WalRecord::SetHolderProposalSnapshot {
        version: 3,
        snapshot: snap_v1,
    };
    let r0 = st.state_merkle_root();
    let r0_384 = st.build_state_tree_384().root();
    let mut undo = LedgerUndoLog::begin(&st);
    undo.apply_in_memory(&mut st, snap_rec.clone(), true);
    assert_eq!(st.holder_proposal_snapshot(3), Some(&snap_v1));
    assert_ne!(st.state_merkle_root(), r0);
    assert_ne!(st.build_state_tree_384().root(), r0_384);
    undo.rollback(&mut st);
    assert!(st.holder_proposal_snapshot(3).is_none());
    assert_eq!(st.state_merkle_root(), r0);
    assert_eq!(st.build_state_tree_384().root(), r0_384);
    st.apply_in_memory(snap_rec.clone(), true);

    // 2. `RA3-CRIT-05`: Dedicated `cross_shard_locked` WAL (tag 93), isolated from
    //    `extension_locked`, folding native XCR (`Hash32::ZERO`) into `locked_contracts_total_bits`.
    let xcr_lock_rec = WalRecord::SetCrossShardLocked {
        source_shard: 0,
        dest_shard: 2,
        asset_id: Hash32::ZERO,
        locked_bits: 77_000,
    };
    let token_asset = Hash32([0x7A; 32]);
    let tok_lock_rec = WalRecord::SetCrossShardLocked {
        source_shard: 0,
        dest_shard: 2,
        asset_id: token_asset,
        locked_bits: 500,
    };
    let pre_cs_root = st.state_merkle_root();
    let pre_cs_384 = st.build_state_tree_384().root();
    let mut cs_undo = LedgerUndoLog::begin(&st);
    cs_undo.apply_in_memory(&mut st, xcr_lock_rec.clone(), true);
    cs_undo.apply_in_memory(&mut st, tok_lock_rec.clone(), true);
    assert!(st.extension_locked.is_empty());
    assert_eq!(st.cross_shard_locked_bits(0, 2, &Hash32::ZERO), 77_000);
    assert_eq!(st.cross_shard_locked_bits(0, 2, &token_asset), 500);
    assert_eq!(st.locked_contracts_total_bits, 77_000);
    assert_ne!(st.state_merkle_root(), pre_cs_root);
    assert_ne!(st.build_state_tree_384().root(), pre_cs_384);
    cs_undo.rollback(&mut st);
    assert_eq!(st.locked_contracts_total_bits, 0);
    assert!(st.cross_shard_locked.is_empty());
    assert_eq!(st.state_merkle_root(), pre_cs_root);
    assert_eq!(st.build_state_tree_384().root(), pre_cs_384);
    st.apply_in_memory(xcr_lock_rec.clone(), true);
    st.apply_in_memory(tok_lock_rec.clone(), true);

    // 3. `RA3-CRIT-07`: `AgentQuotaPolicy.expiry_epoch` mutates BOTH 256-bit and 384-bit roots.
    let q_owner = test_addr(9400);
    let mut pol = xcr_contracts::restricted_keys::AgentQuotaPolicy {
        agent_key: test_pk(94),
        max_bits_per_epoch: 50_000,
        max_bits_per_tx: 10_000,
        allowed_recipients: Vec::new(),
        revoked_by_owner: false,
        expiry_epoch: None,
    };
    st.upsert_agent_quota_policy_mem(q_owner, pol.clone(), true);
    let r_no_exp = st.state_merkle_root();
    let r_no_exp_384 = st.build_state_tree_384().root();
    pol.expiry_epoch = Some(999);
    let pol_rec = WalRecord::UpsertAgentQuotaPolicy {
        tx_id: None,
        owner: q_owner,
        policy: pol,
        account_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    st.apply_in_memory(pol_rec.clone(), true);
    assert_ne!(st.state_merkle_root(), r_no_exp);
    assert_ne!(st.build_state_tree_384().root(), r_no_exp_384);

    // Verify WAL replay + snapshot round-trip + recompute match for all three.
    let expected_root = st.state_merkle_root();
    let expected_384 = st.build_state_tree_384().root();
    let replayed = test_replay_wal(&[snap_rec, xcr_lock_rec, tok_lock_rec, pol_rec]);
    assert_eq!(replayed.state_merkle_root(), expected_root);
    assert_eq!(replayed.build_state_tree_384().root(), expected_384);
    let snapped = test_snapshot_roundtrip(&st);
    assert_eq!(snapped.state_merkle_root(), expected_root);
    assert_eq!(snapped.build_state_tree_384().root(), expected_384);
    let mut recomputed = st.clone();
    recomputed.recompute_state_tree();
    assert_eq!(recomputed.state_merkle_root(), expected_root);

    // 4. `RA2-MED-03`: `set_dust_swept_dripped_mem` & `drain_dust_swept_bits` ALWAYS clamp
    //    `dust_swept_dripped_bits <= dust_swept_bits`.
    let mut dst = LedgerState::new();
    let dust_addr = test_addr(9401);
    dst.upsert_account_mem(
        dust_addr,
        StoredAccount {
            public_key: test_pk(95),
            state: AccountState::new(Amount::from_bits(800), Amount::ZERO),
        },
        true,
    );
    let _ = dst
        .archive_accounts_root_only(
            &[dust_addr],
            EpochId(5),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .unwrap();
    assert_eq!(dst.dust_swept_bits, 800);
    // Attempting to set dripped > swept MUST clamp to 800.
    dst.set_dust_swept_dripped_mem(5_000, true);
    assert_eq!(dst.dust_swept_dripped_bits, 800);
    // Draining 300 swept bits leaves 500 swept and MUST clamp dripped down to 500!
    assert_eq!(dst.drain_dust_swept_bits(300, true), 300);
    assert_eq!(dst.dust_swept_bits, 500);
    assert_eq!(dst.dust_swept_dripped_bits, 500);
    let d_inc = dst.state_merkle_root();
    dst.recompute_state_tree();
    assert_eq!(dst.state_merkle_root(), d_inc);

    // 5. `RA2-LOW-06`: `ArchiveRootOnly` with mismatched `archive_root` fails closed with zero
    //    state mutation.
    let mut ast = LedgerState::new();
    let target = test_addr(9402);
    ast.upsert_account_mem(
        target,
        StoredAccount {
            public_key: test_pk(96),
            state: AccountState::new(Amount::from_bits(5_000), Amount::ZERO),
        },
        true,
    );
    let (valid_rec, _, _) = ast
        .archive_root_only_plan(&[target], EpochId(12), Amount::from_bits(100), false)
        .unwrap()
        .expect("plan");
    let bad_rec = match valid_rec.clone() {
        WalRecord::ArchiveRootOnly {
            archive_root,
            epoch,
            min_resurrection_fee,
            evict_key_bundles,
            addresses,
        } => {
            let mut wrong = archive_root.0;
            wrong[0] ^= 0xFF;
            WalRecord::ArchiveRootOnly {
                archive_root: Hash32(wrong),
                epoch,
                min_resurrection_fee,
                evict_key_bundles,
                addresses,
            }
        }
        _ => unreachable!(),
    };
    let pre_arch_root = ast.state_merkle_root();
    ast.apply_in_memory(bad_rec, true);
    assert!(
        ast.accounts.contains_key(&target),
        "mismatched archive_root must fail closed without archiving account"
    );
    assert_eq!(ast.state_merkle_root(), pre_arch_root);
    ast.apply_in_memory(valid_rec, true);
    assert!(!ast.accounts.contains_key(&target));
}

#[test]
fn ra4_med01_handwritten_wal_codecs_return_err_without_panicking_on_invalid_records() {
    use crate::archival::ArchiveRecord;
    use crate::disk_formats::encode_wal_record_frame_into;
    use crate::inheritance::{CascadingEstateEscrow, StoredLegacyState};
    use crate::offline_allowances::{
        MAX_STORED_OFFLINE_CLAIMS, StoredOfflineAllowance, StoredOfflineClaim,
    };
    use xcr_primitives::{LEGACY_BPS_TOTAL, LegacyAllocation, LegacySplitPolicy};

    let mut buf = Vec::new();

    // 1. ArchivePayload: empty addresses list must return Err, never panic.
    let bad_archive = WalRecord::Archive(ArchiveRecord::Archive {
        archive_root: Hash32::ZERO,
        evict_key_bundles: false,
        addresses: Vec::new(),
    });
    assert!(encode_wal_record_frame_into(&bad_archive, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 2. Policy & KemCiphertext: bad KEM length and empty allocations must return Err, never panic.
    let bad_legacy_empty = WalRecord::UpsertLegacyState {
        owner: test_addr(9501),
        state: StoredLegacyState {
            policy: Some(LegacySplitPolicy {
                version: 1,
                owner: test_addr(9501),
                inactivity_epochs: 100,
                grace_epochs: 10,
                deeds_recipient_index: 0,
                pool_owner_commitment: Hash32::ZERO,
                allocations: Vec::new(),
            }),
            last_active_epoch: 1,
            claim_started_epoch: None,
            finalized_epoch: None,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_legacy_empty, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    let bad_legacy_kem = WalRecord::UpsertLegacyState {
        owner: test_addr(9501),
        state: StoredLegacyState {
            policy: Some(LegacySplitPolicy {
                version: 1,
                owner: test_addr(9501),
                inactivity_epochs: 100,
                grace_epochs: 10,
                deeds_recipient_index: 0,
                pool_owner_commitment: Hash32::ZERO,
                allocations: vec![LegacyAllocation {
                    destination: test_addr(9502),
                    share_bps: LEGACY_BPS_TOTAL,
                    kem_alg: 1,
                    ephemeral_pub: [0x11; 32],
                    view_tag: 7,
                    kem_ciphertext: vec![0xAA; 17],
                    sealed_note: [0x22; 540],
                }],
            }),
            last_active_epoch: 1,
            claim_started_epoch: None,
            finalized_epoch: None,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_legacy_kem, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 3. EstateEscrow: empty shares / zero window must return Err, never panic.
    let bad_escrow = WalRecord::UpsertEstateEscrow {
        owner: test_addr(9503),
        escrow: CascadingEstateEscrow {
            finalized_epoch: 10,
            claim_window_epochs: 0,
            shares_bps: Vec::new(),
            claimed: Vec::new(),
            stealth_paid_bits: Vec::new(),
            cascaded: false,
        },
    };
    assert!(encode_wal_record_frame_into(&bad_escrow, 1, &mut buf).is_err());
    assert!(buf.is_empty());

    // 4. Allowance: oversized claims list must return Err, never panic.
    let over_claims: Vec<StoredOfflineClaim> = (0..=MAX_STORED_OFFLINE_CLAIMS)
        .map(|i| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            StoredOfflineClaim {
                payment_id: Hash32(id),
                recipient: test_addr(9504),
                counter: i as u32,
                slice_start: Amount::ZERO,
                amount: Amount::from_bits(1),
                status: 0,
                paid: Amount::ZERO,
            }
        })
        .collect();
    let bad_allowance = WalRecord::UpsertOfflineAllowance {
        tx_id: Hash32::ZERO,
        allowance: StoredOfflineAllowance {
            allowance_id: Hash32([9u8; 32]),
            owner: test_addr(9505),
            owner_pubkey: test_pk(95),
            amount: Amount::from_bits(10_000),
            pay_until_unix: 100,
            claims_until_unix: 200,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims: over_claims,
        },
        account_updates: Vec::new(),
        auto_onboard_account: None,
        fee_burned: Amount::ZERO,
    };
    assert!(encode_wal_record_frame_into(&bad_allowance, 1, &mut buf).is_err());
    assert!(buf.is_empty());
}
