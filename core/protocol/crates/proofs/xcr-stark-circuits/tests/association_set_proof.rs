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

//! The zero-knowledge Proof of Innocence for pool payments: it round-trips through its encoding,
//! verifies for the payment it was made for, and the bytes a recipient receives carry no Merkle
//! path, leaf or note commitment.

use xcr_primitives::{ChainDomain, Hash32};
use xcr_stark::Fp;
use xcr_stark_circuits::association_set_air::clean_leaf;
use xcr_stark_circuits::association_set_proof::{
    CarryError, CleanLeaf, CleanSet, InnocenceError, PoolInnocence, prove_pool_innocence,
    verify_pool_innocence,
};
use xcr_stark_circuits::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark_circuits::pool_air::SpendInput;
use xcr_stark_circuits::pool_tx::{Deposit, PoolTx, build_pool_tx, build_pool_tx_in_era};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-poi-test", Hash32([0x6b; 32]));

/// Alice holds two notes in the pool, both in a published clean set among decoys, and pays Bob
/// with both.
struct Payment {
    tx: PoolTx,
    inputs: Vec<SpendInput>,
    clean: CleanSet,
    leaves: Vec<CleanLeaf>,
}

fn payment() -> Payment {
    let alice = SpendingKey::from_seed(&[0x71; 32]);
    let bob = SpendingKey::from_seed(&[0x72; 32]);
    let mut pool_tree = NoteTree::new();
    let mut clean_notes = Vec::new();
    let mut inputs = Vec::new();
    for (i, value) in [700u64, 500].into_iter().enumerate() {
        let (_, decoy) = create_note(&bob.address(), 9, b"", &[0x80 + i as u8; 32]).unwrap();
        clean_notes.push((decoy.cm, pool_tree.append(decoy.cm).unwrap() as u32));
        let (note, enc) = create_note(&alice.address(), value, b"", &[0x90 + i as u8; 32]).unwrap();
        let position = pool_tree.append(enc.cm).unwrap() as u32;
        clean_notes.push((enc.cm, position));
        inputs.push(SpendInput {
            note,
            position,
            path: Vec::new(),
            ask: alice.ask,
            nk: alice.nk,
        });
    }
    for input in &mut inputs {
        input.path = pool_tree.path(u64::from(input.position)).unwrap();
    }
    let clean = CleanSet::from_notes(&clean_notes);
    let leaves = inputs
        .iter()
        .map(|i| clean.leaf(&i.note.commitment(), i.position).unwrap())
        .collect();
    let out = create_note(&bob.address(), 1_190, b"coffee", &[0xa0; 32]).unwrap();
    let tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        &inputs,
        &[out],
        10,
        None,
        None,
        [0xa1; 32],
    )
    .unwrap();
    Payment {
        tx,
        inputs,
        clean,
        leaves,
    }
}

/// Proves CLAIM-PRIV-02: what the recipient receives identifies no leaf. The encoded proof
/// verifies for its payment (allowed) and a proof against a set the recipient does not accept is
/// refused; and neither the spent notes' commitments, nor any Merkle sibling of the clean set or
/// of the pool tree, nor any field element of a commitment appears in the transmitted bytes.
#[test]
fn the_recipient_learns_no_leaf_path_or_commitment() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb0; 32]).unwrap();
    let bytes = poi.to_bytes();
    eprintln!("Proof of Innocence for 2 inputs: {} bytes", bytes.len());
    let received = PoolInnocence::from_bytes(&bytes).unwrap();
    assert_eq!(received, poi);
    assert_eq!(received.association_root(), Some(root));
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[root]),
        Ok(())
    );
    let mut other_root = root;
    other_root[0] += Fp::ONE;
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[other_root]),
        Err(InnocenceError::RootNotAccepted)
    );

    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    for (input, leaf) in p.inputs.iter().zip(&p.leaves) {
        let cm = input.note.commitment();
        assert!(!contains(&digest_bytes(&cm)), "leaf commitment leaked");
        let named = clean_leaf(&cm, input.position);
        assert!(!contains(&digest_bytes(&named)), "clean leaf leaked");
        for felt in cm {
            assert!(
                !contains(&felt.value().to_le_bytes()),
                "commitment element leaked"
            );
        }
        // Both trees hold four leaves, so the siblings at levels 0 and 1 are the real
        // neighbours that locate the leaf; higher ones are roots of empty subtrees, constants
        // of every tree that say nothing.
        for sib in leaf.siblings[..2].iter().chain(&input.path[..2]) {
            assert!(!contains(&digest_bytes(sib)), "Merkle path leaked");
        }
    }
}

/// A Proof of Innocence for a deposit (no shielded input) is refused: its source is public.
#[test]
fn a_payment_that_spends_no_note_has_no_proof_of_innocence() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb1; 32]).unwrap();
    let mut deposit_like = p.tx.clone();
    deposit_like.nullifiers.clear();
    assert_eq!(
        verify_pool_innocence(&CHAIN, &deposit_like, &poi, &[root]),
        Err(InnocenceError::NoShieldedInputs)
    );
    assert!(prove_pool_innocence(&CHAIN, &deposit_like, &[], &[], root, [0; 32]).is_err());
    // Truncated or padded encodings never decode.
    let bytes = poi.to_bytes();
    assert!(PoolInnocence::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(PoolInnocence::from_bytes(&padded).is_none());
}

#[test]
fn mixed_public_deposit_and_clean_shielded_note_is_rejected_and_era_is_carried_forward() {
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_stark_circuits::association_set_air::{CleanOriginWitness, prove_clean_origin};
    use xcr_stark_circuits::pool::{MAX_NOTE_ERA, global_position};

    let alice = SpendingKey::from_seed(&[0xc1; 32]);
    let bob = SpendingKey::from_seed(&[0xc2; 32]);
    let mut pool_tree = NoteTree::new();

    // Alice holds a tiny 1-bit clean shielded note in the pool and in the published CleanSet:
    let (clean_note, clean_enc) = create_note(&alice.address(), 1, b"", &[0xc3; 32]).unwrap();
    let pos = pool_tree.append(clean_enc.cm).unwrap() as u32;
    let mut clean = CleanSet::from_notes(&[(clean_enc.cm, pos)]);
    let leaf = clean.leaf(&clean_enc.cm, pos).unwrap();

    let input = SpendInput {
        note: clean_note.clone(),
        position: pos,
        path: pool_tree.path(u64::from(pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };

    // Attacker mixes the 1-bit clean note with a 1,000,000-bit unscreened public Deposit:
    let mut dep_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xc4; 32]);
    let deposit = Deposit {
        from: dep_kp.address(),
        amount: 1_000_000,
        public_key: dep_kp.public_key(),
        signature: Vec::new(),
    };
    let out = create_note(&bob.address(), 999_991, b"launder", &[0xc5; 32]).unwrap();
    let out_cm = out.1.cm;
    let mut mixed_tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        std::slice::from_ref(&input),
        &[out],
        10,
        Some(deposit),
        None,
        [0xc6; 32],
    )
    .unwrap();
    let sig = dep_kp
        .sign_publishing_key_bundle(mixed_tx.tx_id(&CHAIN).as_bytes())
        .unwrap();
    mixed_tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    assert_eq!(mixed_tx.verify_proof(&CHAIN), Ok(()));

    // 1. Honest prover refuses to build a PoolInnocence for a mixed deposit transaction:
    assert!(
        prove_pool_innocence(
            &CHAIN,
            &mixed_tx,
            std::slice::from_ref(&input),
            std::slice::from_ref(&leaf),
            clean.root(),
            [0xc7; 32],
        )
        .is_err()
    );

    // 2. Even if an attacker manually proves CleanOriginProof for the 1-bit spent note bound to
    //    `mixed_tx.tx_id`, BOTH `verify_pool_innocence` and `CleanSet::carry_forward` MUST reject!
    let manual_witness = CleanOriginWitness::from_note(
        &clean_note,
        alice.ask,
        alice.nk,
        pos,
        leaf.position,
        leaf.siblings.clone(),
    );
    let crafted_poi = PoolInnocence {
        proofs: vec![
            prove_clean_origin(
                clean.root(),
                &manual_witness,
                mixed_tx.tx_id(&CHAIN).0,
                [0xc8; 32],
            )
            .unwrap(),
        ],
    };
    assert_eq!(
        verify_pool_innocence(&CHAIN, &mixed_tx, &crafted_poi, clean.roots()),
        Err(InnocenceError::UnscreenedPublicDeposit)
    );
    let pool_with_mixed = vec![clean_enc.cm, out_cm];
    assert_eq!(
        clean.carry_forward(&CHAIN, &mixed_tx, &crafted_poi, 0, &pool_with_mixed),
        Err(CarryError::Innocence(
            InnocenceError::UnscreenedPublicDeposit
        ))
    );
    assert!(!clean.contains(&out_cm, 1));

    // 3. Multi-era `carry_forward` binds `tx.era` instead of hardcoding era 0, and `add_notes_global`
    //    preserves full u64 positions without `as u32` truncation:
    let mut era1_set = CleanSet::new();
    era1_set.add_notes_in_era(1, &[(clean_enc.cm, pos)]);
    let era1_leaf = era1_set.leaf_in_era(&clean_enc.cm, 1, pos).unwrap();
    let (era1_note, era1_enc) = create_note(&alice.address(), 500, b"", &[0xc9; 32]).unwrap();
    let mut era1_tree = NoteTree::new();
    let era1_pos = era1_tree.append(era1_enc.cm).unwrap() as u32;
    let mut era1_clean = CleanSet::new();
    era1_clean.add_notes_in_era(1, &[(era1_enc.cm, era1_pos)]);
    let era1_clean_leaf = era1_clean.leaf_in_era(&era1_enc.cm, 1, era1_pos).unwrap();
    let _ = era1_leaf;
    let era1_in = SpendInput {
        note: era1_note,
        position: era1_pos,
        path: era1_tree.path(u64::from(era1_pos)).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let era1_out = create_note(&bob.address(), 490, b"", &[0xca; 32]).unwrap();
    let era1_out_cm = era1_out.1.cm;
    let era1_tx = build_pool_tx_in_era(
        &CHAIN,
        1,
        era1_tree.root(),
        std::slice::from_ref(&era1_in),
        &[era1_out],
        10,
        None,
        None,
        [0xcb; 32],
    )
    .unwrap();
    let era1_poi = prove_pool_innocence(
        &CHAIN,
        &era1_tx,
        std::slice::from_ref(&era1_in),
        &[era1_clean_leaf],
        era1_clean.root(),
        [0xcc; 32],
    )
    .unwrap();
    let era1_pool = vec![era1_enc.cm, era1_out_cm];
    assert_eq!(
        era1_clean.carry_forward(&CHAIN, &era1_tx, &era1_poi, 1, &era1_pool),
        Ok(1)
    );
    assert!(era1_clean.contains_in_era(&era1_out_cm, 1, 1));
    assert!(!era1_clean.contains_in_era(&era1_out_cm, 0, 1));

    // Explicit-era `carry_forward_in_era` records outputs in a newer `output_era > tx.era`
    // (cross-era rollover spend) and rejects `output_era < tx.era` or `> MAX_NOTE_ERA`:
    assert_eq!(
        era1_clean.carry_forward_in_era(&CHAIN, &era1_tx, &era1_poi, 0, &era1_pool),
        Err(CarryError::PositionOutOfRange)
    );
    assert_eq!(
        era1_clean.carry_forward_in_era(&CHAIN, &era1_tx, &era1_poi, MAX_NOTE_ERA + 1, &era1_pool),
        Err(CarryError::PositionOutOfRange)
    );
    let era2_pool = vec![era1_out_cm];
    assert_eq!(
        era1_clean.carry_forward_in_era(&CHAIN, &era1_tx, &era1_poi, 2, &era2_pool),
        Ok(1)
    );
    assert!(era1_clean.contains_in_era(&era1_out_cm, 2, 0));

    let hi_pos = global_position(2, 7);
    assert_eq!(era1_clean.add_notes_global(&[(era1_out_cm, hi_pos)]), Ok(1));
    assert!(era1_clean.contains_in_era(&era1_out_cm, 2, 7));
    assert!(!era1_clean.contains_in_era(&era1_out_cm, 0, 7));
    assert_eq!(
        era1_clean.add_notes_global(&[(era1_out_cm, global_position(MAX_NOTE_ERA + 1, 0))]),
        Err(CarryError::PositionOutOfRange)
    );
}
