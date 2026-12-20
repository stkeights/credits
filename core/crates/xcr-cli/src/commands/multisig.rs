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

//! Multisig account commands.

use xcr_cli::{
    cli_multisig_combine, cli_multisig_create, cli_multisig_review_and_sign,
    cli_multisig_review_and_sign_allow_unchecked,
};

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli multisig-create`.
pub(crate) fn cmd_multisig_create(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        ..
    } = opts.clone();
    match cli_multisig_create(threshold, &multisig_members_csv) {
        Ok((policy_uri, hex66, address)) => {
            println!("Multisig policy (share with every member): {policy_uri}");
            println!("Watch-only account key                    : {hex66}");
            println!("Account address                           : {address}");
            println!(
                "Each spend carries {threshold} separate hybrid signatures; the policy becomes public on first spend."
            );
        }
        Err(e) => fail(&format!("multisig-create failed: {e}")),
    };
}

/// Formats multisig review lines with terminal ANSI/OSC/BiDi sanitization (`17 H-07`).
pub(crate) fn format_sanitized_review_lines(review_lines: &[String]) -> Vec<String> {
    review_lines.iter().map(|line| clean_term(line)).collect()
}

/// `xcr-cli multisig-sign`.
pub(crate) fn cmd_multisig_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        unsigned_uri,
        multisig_policy_uri,
        allow_unchecked,
        ..
    } = opts.clone();
    let res = if allow_unchecked {
        cli_multisig_review_and_sign_allow_unchecked(
            &wallet_path,
            &multisig_policy_uri,
            &unsigned_uri,
        )
    } else {
        cli_multisig_review_and_sign(&wallet_path, &multisig_policy_uri, &unsigned_uri)
    };
    match res {
        Ok((review, share)) => {
            for line in format_sanitized_review_lines(&review.lines()) {
                println!("{line}");
            }
            println!("Member signature (send to the combiner): {share}");
        }
        Err(e) => fail(&format!("multisig-sign failed: {e}")),
    };
}

/// `xcr-cli multisig-combine`.
pub(crate) fn cmd_multisig_combine(opts: &CliOpts) {
    let CliOpts {
        unsigned_uri,
        multisig_policy_uri,
        multisig_signatures_csv,
        ..
    } = opts.clone();
    match cli_multisig_combine(
        &multisig_policy_uri,
        &multisig_signatures_csv,
        &unsigned_uri,
    ) {
        Ok(signed_uri) => println!("Signed cold reply: {signed_uri}"),
        Err(e) => fail(&format!("multisig-combine failed: {e}")),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multisig_review_strips_ansi_and_bidi_escape_injection() {
        let injected = vec![
            "Recipient: \x1b[1A\x1b[2Kspoofed".to_owned(),
            "Memo: \u{202E}evil\x1b]52;c;ZGF0YQ==\x07".to_owned(),
        ];
        let safe = format_sanitized_review_lines(&injected);
        for line in &safe {
            assert!(!line.contains('\x1b'), "ANSI escape leaked: {line:?}");
            assert!(!line.contains('\u{202E}'), "BiDi RLO leaked: {line:?}");
            assert!(!line.contains('\x07'), "BEL control leaked: {line:?}");
        }
    }
}
