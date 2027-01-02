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

//! **Long codes in short pieces.**
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcrpart1_<id>_<i>_<n>_<text>` chunking, collector, and URL-safe
//!   base64 framing now delegate directly to `xcr-protocol` (`xcr_contracts::multipart_qr`).

pub use xcr_contracts::multipart_qr::{
    MAX_PARTS, PART_PREFIX, Part, PartCollector, PartProgress, QR_PART_CHARS, SMS_PART_CHARS,
    TEXT_PARTS_DOMAIN, b64url_decode, b64url_encode, code_id, parse_part, split_into_parts,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_join_in_any_order_with_repeats() {
        let code: String = b64url_encode(&(0..5_500u32).map(|i| i as u8).collect::<Vec<_>>());
        let parts = split_into_parts(&code, QR_PART_CHARS).unwrap();
        assert_eq!(parts.len(), code.len().div_ceil(QR_PART_CHARS));
        assert!(parts.iter().all(|p| p.len() <= QR_PART_CHARS + 30));
        let mut c = PartCollector::new();
        let mut order: Vec<usize> = (0..parts.len()).rev().collect();
        order.insert(2, 0);
        let mut done = None;
        for i in order {
            match c.add(&parts[i]) {
                PartProgress::Complete(s) => done = Some(s),
                PartProgress::Partial { count, .. } => assert_eq!(count, parts.len()),
                PartProgress::Whole(_) => panic!("a part read as a whole code"),
            }
        }
        assert_eq!(done.unwrap(), code);
    }

    #[test]
    fn short_codes_stay_whole_and_sms_parts_fit_one_message() {
        assert_eq!(
            split_into_parts("address:ab", 100).unwrap(),
            vec!["address:ab"]
        );
        let mut c = PartCollector::new();
        assert_eq!(
            c.add(" address:ab "),
            PartProgress::Whole("address:ab".into())
        );
        let code = "A".repeat(7_400);
        let parts = split_into_parts(&code, SMS_PART_CHARS).unwrap();
        assert!(parts.iter().all(|p| p.len() <= 160), "{}", parts[0].len());
        // A gateway may receive several parts in one message.
        let all = parts.join("\n");
        assert_eq!(c.add(&all), PartProgress::Complete(code));
    }

    #[test]
    fn a_changed_part_never_joins_into_a_different_code() {
        let code = "B".repeat(2_000);
        let mut parts = split_into_parts(&code, 500).unwrap();
        parts[1] = parts[1].replace("BBBB", "BBBC");
        let mut c = PartCollector::new();
        for p in &parts {
            assert!(!matches!(c.add(p), PartProgress::Complete(_)));
        }
        // Parts of another code start a fresh collection.
        let other = split_into_parts(&"C".repeat(2_000), 500).unwrap();
        assert!(matches!(
            c.add(&other[0]),
            PartProgress::Partial { have: 1, count: 4 }
        ));
        assert!(parse_part("xcrpart1_zzzzzzzz_1_2_x").is_none());
        assert!(parse_part("xcrpart1_0011aabb_3_2_x").is_none());
    }
}
