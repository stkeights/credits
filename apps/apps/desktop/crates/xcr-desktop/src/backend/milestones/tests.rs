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

//! A staged pledge's schedule is checked the way every node checks it, and the pledges a
//! wallet follows are remembered per wallet and network.

use xcr_primitives::{Address, Hash32};
use xcr_sdk::milestone_pledges::{MAX_TRANCHE_HORIZON_SECS, UNLOCKS_WHEN_FUNDED};

use super::{
    MAX_STAGE_DAYS, Stage, forget, milestone_book_path, parse_percent, percent, remember,
    remembered, schedule,
};

const NOW: u64 = 1_900_000_000;
const DEADLINE: u64 = NOW + 30 * 86_400;

fn stage(share_bps: u16, after_days: u32) -> Stage {
    Stage {
        share_bps,
        after_days,
    }
}

#[test]
fn stages_become_the_schedule_core_signs() {
    let t = schedule(
        &[stage(2_500, 0), stage(3_500, 30), stage(4_000, 90)],
        DEADLINE,
        NOW,
    )
    .unwrap();
    assert_eq!(t.len(), 3);
    assert_eq!(
        (t[0].share_bps, t[0].unlock_unix),
        (2_500, UNLOCKS_WHEN_FUNDED)
    );
    assert_eq!(t[1].unlock_unix, DEADLINE + 30 * 86_400);
    assert_eq!(t[2].unlock_unix, DEADLINE + 90 * 86_400);
    // The first stage is paid at funding whatever its day count says.
    let t = schedule(&[stage(5_000, 99), stage(5_000, 1)], DEADLINE, NOW).unwrap();
    assert_eq!(t[0].unlock_unix, UNLOCKS_WHEN_FUNDED);
    // The furthest core allows is exactly what the form allows.
    assert_eq!(u64::from(MAX_STAGE_DAYS) * 86_400, MAX_TRANCHE_HORIZON_SECS);
    assert!(
        schedule(
            &[stage(5_000, 0), stage(5_000, MAX_STAGE_DAYS)],
            DEADLINE,
            NOW
        )
        .is_ok()
    );
}

#[test]
fn a_schedule_core_would_refuse_is_explained_in_plain_words() {
    let why = |stages: &[Stage]| schedule(stages, DEADLINE, NOW).unwrap_err();
    assert!(why(&[stage(10_000, 0)]).contains("2 to 4 stages"));
    assert!(why(&[stage(2_000, 0); 5]).contains("2 to 4 stages"));
    assert!(why(&[stage(2_500, 0), stage(3_500, 30), stage(3_000, 90)]).contains("exactly 100%"));
    assert!(why(&[stage(5_000, 0), stage(0, 30), stage(5_000, 60)]).contains("above 0%"));
    assert!(why(&[stage(5_000, 0), stage(5_000, 0)]).contains("after the deadline"));
    assert!(
        why(&[stage(2_500, 0), stage(3_500, 60), stage(4_000, 60)])
            .contains("later than the one before")
    );
    assert!(why(&[stage(5_000, 0), stage(5_000, MAX_STAGE_DAYS + 1)]).contains("two years"));
    // The deadline itself: not in the past, not more than a year out.
    let two = [stage(5_000, 0), stage(5_000, 30)];
    assert!(schedule(&two, NOW, NOW).unwrap_err().contains("a year"));
    assert!(
        schedule(&two, NOW + 366 * 86_400, NOW)
            .unwrap_err()
            .contains("a year")
    );
    for said in [
        why(&[stage(10_000, 0)]),
        why(&[stage(5_000, 0), stage(5_000, 0)]),
    ] {
        assert!(!said.to_lowercase().contains("tranche"), "{said}");
    }
}

#[test]
fn percentages_are_read_exactly_or_not_at_all() {
    assert_eq!(parse_percent("25"), Some(2_500));
    assert_eq!(parse_percent(" 12.5% "), Some(1_250));
    assert_eq!(parse_percent("33.33"), Some(3_333));
    assert_eq!(parse_percent("0.01"), Some(1));
    assert_eq!(parse_percent(".5"), Some(50));
    assert_eq!(parse_percent("99.99"), Some(9_999));
    for bad in [
        "",
        ".",
        "0",
        "0.00",
        "100",
        "100.00",
        "250",
        "12.345",
        "1e2",
        "-5",
        "+5",
        "५",
        "1,5",
        "4294967297",
        "12.5.1",
    ] {
        assert_eq!(parse_percent(bad), None, "{bad}");
    }
    assert_eq!(percent(2_500), "25%");
    assert_eq!(percent(1_250), "12.5%");
    assert_eq!(percent(3_333), "33.33%");
    assert_eq!(percent(5), "0.05%");
}

#[test]
fn followed_pledges_are_remembered_per_wallet_and_network() {
    let dir = std::env::temp_dir().join(format!("xcr-desktop-staged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let seed = [3u8; 32];
    let me = xcr_sdk::account_keypair(&seed).address();
    let path = milestone_book_path(&dir, &me, "testnet");
    assert_ne!(path, milestone_book_path(&dir, &me, "mainnet"));
    assert_ne!(
        path,
        milestone_book_path(&dir, &Address::from_bytes([9; 32]), "testnet")
    );
    assert!(remembered(&path, &seed).is_empty());

    let (a, b) = (Hash32([1; 32]), Hash32([2; 32]));
    remember(&path, &seed, &a);
    remember(&path, &seed, &b);
    remember(&path, &seed, &a);
    assert_eq!(
        remembered(&path, &seed),
        vec![b, a],
        "newest first, once each"
    );
    forget(&path, &seed, &b);
    assert_eq!(remembered(&path, &seed), vec![a]);
    remember(&path, &seed, &b);
    assert_eq!(remembered(&path, &seed), vec![b, a]);
    // Sealed with the wallet's seed: another wallet reads nothing, and the IDs aren't in the
    // file as text.
    assert!(remembered(&path, &[4; 32]).is_empty());
    let seg_paths = xcr_sdk::EncryptedActivityLog::open_segmented_log(&path, &seed)
        .unwrap()
        .segment_paths()
        .unwrap();
    assert!(
        !seg_paths.is_empty(),
        "segmented milestones book should exist"
    );
    let hex = a.to_hex();
    for sp in seg_paths {
        let raw = std::fs::read(&sp).unwrap();
        assert!(!raw.windows(hex.len()).any(|w| w == hex.as_bytes()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
