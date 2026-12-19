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

//! The private receiving address and scanning for payments to it.

use xcr_cli::{cli_scan_and_claim_stealth_v2, cli_stealth_address};
use xcr_primitives::{Address, Amount};
use xcr_sdk::sanitize_terminal_text;

use crate::{CliOpts, fail};

/// Formats a `scan` / `claim-stealth` output line with terminal escape & BiDi sanitization (`H6`).
pub(crate) fn format_stealth_match_line(
    ot_addr: &Address,
    amt: Amount,
    claimed: bool,
    new_bal: Amount,
    dec_memo: Option<&str>,
) -> String {
    let memo_tag = dec_memo
        .map(|m| format!(" | Memo: \"{}\"", sanitize_terminal_text(m)))
        .unwrap_or_default();
    if claimed {
        format!(
            "  [CLAIMED] {ot_addr} -> +{} (New Pocket Balance: {}){memo_tag}",
            amt.format_symbolic(),
            new_bal.format_symbolic()
        )
    } else {
        format!(
            "  [UNCLAIMED] {ot_addr} : {}{memo_tag} (run `claim-stealth` to sweep into Pocket)",
            amt.format_symbolic()
        )
    }
}

/// `xcr-cli stealth-address`.
pub(crate) fn cmd_stealth_address(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_stealth_address(&wallet_path) {
        Ok((account_addr, stealth_uri)) => {
            println!("Wallet File    : {}", wallet_path.display());
            println!("Pocket Address : {account_addr}");
            println!("Stealth URI    : {stealth_uri}");
        }
        Err(e) => fail(&format!("stealth-address failed: {e}")),
    };
}

/// `xcr-cli scan`.
pub(crate) fn cmd_scan(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let do_claim = cmd == "claim-stealth";
        match cli_scan_and_claim_stealth_v2(&wallet_path, node_addr, do_claim) {
            Ok((scanned, matches)) => {
                println!(
                    "Scanned {scanned} unspent stealth outputs via 1-byte view tag ({} owned by wallet):",
                    matches.len()
                );
                for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                    println!(
                        "{}",
                        format_stealth_match_line(
                            &ot_addr,
                            amt,
                            claimed,
                            new_bal,
                            dec_memo.as_deref()
                        )
                    );
                }
            }
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_match_line_sanitizes_terminal_escapes_and_bidi_in_memo() {
        let addr = Address::from_bytes([0x11; 32]);
        let amt = Amount::from_credits(3).unwrap();
        let bal = Amount::from_credits(10).unwrap();
        let poisoned = "invoice \x1b[31m#42\x1b[0m \x1b]8;;https://evil.example\x07link\x1b]8;;\x07 \u{202E}999\r\nSPOOF";
        let claimed = format_stealth_match_line(&addr, amt, true, bal, Some(poisoned));
        assert!(!claimed.contains('\x1b'));
        assert!(!claimed.contains('\x07'));
        assert!(!claimed.contains('\u{202E}'));
        assert!(!claimed.contains('\n'));
        assert!(!claimed.contains('\r'));
        assert!(claimed.contains("Memo: \"invoice #42 link 999SPOOF\""));

        let unclaimed = format_stealth_match_line(&addr, amt, false, Amount::ZERO, Some(poisoned));
        assert!(!unclaimed.contains('\x1b'));
        assert!(!unclaimed.contains('\u{202E}'));
        assert!(unclaimed.contains("Memo: \"invoice #42 link 999SPOOF\""));
    }
}
