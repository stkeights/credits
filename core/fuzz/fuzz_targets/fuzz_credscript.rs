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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `CredScript::from_bytes`, `CredScript::from_uri`,
//! `analyze_script` (AOT `analyze_slice` cost/sigop/duplicate-key bounds), `decode_witness_stack`,
//! and `evaluate` / `evaluate_with_covenant` / `evaluate_payouts_with_context` (`eval_slice`).

use libfuzzer_sys::fuzz_target;
use xcr_contracts::credscript::{
    CovenantEvalCtx, CredEvalContext, CredScript, CredScriptOutput, CredScriptTxContext,
    CredWitnessItem, analyze_script, decode_witness_stack,
};
use xcr_primitives::{Address, Amount, Hash32};

fuzz_target!(|data: &[u8]| {
    // 1. Direct script + URI + witness stack decoders.
    let _ = CredScript::from_uri(&String::from_utf8_lossy(data));
    let _ = decode_witness_stack(data);

    let ctx = CredEvalContext {
        spend_digest: Hash32([0x42; 32]),
        now_unix: 1_800_000_000,
        primary_recipient: Address::from_bytes([0x11; 32]),
    };
    let cov = CovenantEvalCtx {
        recipient: Address::from_bytes([0x11; 32]),
        amount_bits: 1_000_000,
        current_epoch: 50,
        oracle_price_bits: Some(250_000),
    };
    let payouts = [(
        Address::from_bytes([0x11; 32]),
        Amount::from_bits(1_000_000),
    )];
    let outputs = CredScriptOutput::vec_from_payouts(&payouts, Hash32::ZERO);
    let tx_ctx = CredScriptTxContext {
        epoch: 50,
        in_amount: Amount::from_bits(1_000_000),
        in_asset: Hash32::ZERO,
        outputs: &outputs,
    };

    // 2. Parse script from full input and evaluate with empty + hostile witnesses.
    if let Some(script) = CredScript::from_bytes(data) {
        let _ = analyze_script(&script);
        let _ = script.try_to_bytes();
        let _ = script.evaluate(&[], &ctx);
        let _ = script.evaluate_with_covenant(&[], &ctx, &cov);
        let _ = script.evaluate_payouts_with_context(
            &[],
            &ctx.spend_digest,
            ctx.now_unix,
            &payouts,
            Some(&tx_ctx),
            Some(&cov),
        );
    }

    // 3. Split fuzz input into `(script_bytes, witness_bytes)` via 2-byte length prefix so
    //    libFuzzer jointly mutates both scripts and hostile witnesses (`eval_slice`).
    if data.len() >= 2 {
        let script_len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let rest = &data[2..];
        let cut = script_len.min(rest.len());
        let (script_bytes, witness_bytes) = rest.split_at(cut);
        if let Some(script) = CredScript::from_bytes(script_bytes) {
            let _ = analyze_script(&script);
            let witness = decode_witness_stack(witness_bytes).unwrap_or_else(|| {
                vec![
                    CredWitnessItem::SignatureBytes(witness_bytes.to_vec()),
                    CredWitnessItem::RedeemScript(witness_bytes.to_vec()),
                ]
            });
            let _ = script.evaluate(&witness, &ctx);
            let _ = script.evaluate_with_covenant(&witness, &ctx, &cov);
            let _ = script.evaluate_payouts_with_context(
                &witness,
                &ctx.spend_digest,
                ctx.now_unix,
                &payouts,
                Some(&tx_ctx),
                Some(&cov),
            );
        }
    }
});
