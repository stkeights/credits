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

//! Pins holder-consent seal encoding (`HolderSignal(u128)`), refusal boundaries, and transparent
//! holder signals on the Mainnet path.

use xcr_consensus::{
    HOLDER_REFUSAL_BPS, HOLDER_SNAPSHOT_EPOCHS, HolderChoiceWire, HolderTally, NetworkProfile,
    SealedHolderSignal, TransparentHolderSignal, count_sealed_holder_signal,
    decode_holder_signal_op, encode_holder_signal_op, holder_signal_op_id, holders_refuse,
};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, EpochId};

#[test]
fn holder_consent_seal_encoding_and_refusal_boundaries_are_pinned() {
    assert_eq!(HOLDER_REFUSAL_BPS, 1_000);
    assert_eq!(HOLDER_SNAPSHOT_EPOCHS, 43_200);
    assert_eq!(BITS_PER_CREDIT, 1_000_000_000_000);

    // 1. Standard refusal boundary.
    let pool = 1_000_000u128;
    let tenth = pool * HOLDER_REFUSAL_BPS / 10_000;
    assert!(!holders_refuse(0, 0, pool), "silence is consent");
    assert!(holders_refuse(0, tenth, pool));
    assert!(!holders_refuse(0, tenth - 1, pool));

    let signal = SealedHolderSignal {
        snapshot_root: [1; 32],
        unspent_root: [2; 32],
        proposal: [3; 32],
        choice: HolderChoiceWire::No,
        value: tenth,
        signal_nullifier: [4; 32],
        version: 2,
        pool_value_at_snapshot: pool,
        proof: vec![9; 16],
    };
    let enc = encode_holder_signal_op(&signal);
    assert_eq!(decode_holder_signal_op(&enc).as_ref(), Some(&signal));
    assert_ne!(holder_signal_op_id(&enc), xcr_primitives::Hash32::ZERO);

    // 2. Full 128-bit `HolderSignal(u128)` scale above `u64::MAX` (~2.73B XCR * 10^12 bits):
    //    both snapshot pool and 10% refusal weight strictly exceed `u64::MAX` without truncation.
    let mega_pool: u128 = 2_700_000_000u128 * BITS_PER_CREDIT;
    let mega_tenth: u128 = mega_pool * HOLDER_REFUSAL_BPS / 10_000;
    assert!(mega_pool > u128::from(u64::MAX));
    assert!(mega_tenth > u128::from(u64::MAX));
    assert!(!holders_refuse(0, mega_tenth - 1, mega_pool));
    assert!(holders_refuse(0, mega_tenth, mega_pool));

    let huge_signal = SealedHolderSignal {
        snapshot_root: [0x11; 32],
        unspent_root: [0x22; 32],
        proposal: [0x33; 32],
        choice: HolderChoiceWire::No,
        value: mega_tenth,
        signal_nullifier: [0x44; 32],
        version: 3,
        pool_value_at_snapshot: mega_pool,
        proof: vec![0xAB; 32],
    };
    let huge_enc = encode_holder_signal_op(&huge_signal);
    let huge_dec = decode_holder_signal_op(&huge_enc).expect("u128 holder signal must decode");
    assert_eq!(huge_dec, huge_signal);
    assert_eq!(huge_dec.value, mega_tenth);
    assert_eq!(huge_dec.pool_value_at_snapshot, mega_pool);

    // Tallying enforces authoritative snapshot equality and nullifier-once deduplication.
    let mut tally = HolderTally::default();
    assert!(!count_sealed_holder_signal(
        &mut tally,
        &huge_dec,
        mega_pool - 1
    ));
    assert!(count_sealed_holder_signal(&mut tally, &huge_dec, mega_pool));
    assert!(!count_sealed_holder_signal(
        &mut tally, &huge_dec, mega_pool
    ));
    assert!(tally.refuses(mega_pool));

    // 3. Transparent holder signal supports full 128-bit balances above `u64::MAX` and domain-separates
    //    its nullifier from shielded nullifiers.
    let chain = NetworkProfile::Mainnet.chain_domain();
    let transparent = TransparentHolderSignal {
        voter: Address::from_bytes([0x55; 32]),
        proposal: [0x33; 32],
        version: 3,
        choice: HolderChoiceWire::No,
        snapshot_balance: Amount::from_bits(mega_tenth),
        snapshot_epoch: EpochId(HOLDER_SNAPSHOT_EPOCHS),
        signature: vec![0x77; 64],
    };
    assert_ne!(
        transparent.signing_digest(&chain),
        xcr_primitives::Hash32::ZERO
    );
    assert_ne!(transparent.nullifier(), huge_signal.signal_nullifier);
}
