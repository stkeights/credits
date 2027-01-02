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

//! Three wallets share a tab by passing codes, and each one's screen says the same thing.

use std::path::PathBuf;

use xcr_primitives::{Address, Amount};
use xcr_sdk::group_tabs::{Countersignature, Group, Split};
use xcr_sdk::{account_keypair, parse_decimal_xcr};
use xcr_wallet::group_tabs::{
    add_expense, create_group, export_tab, import_codes, join_group, parse_split,
};

use super::view::{ShareCode, build, signed_amount};
use super::{SplitChoice, agree_to, group_tab_book_path, plain_refusal};

struct Device {
    seed: [u8; 32],
    book: PathBuf,
}

impl Device {
    fn new(dir: &std::path::Path, n: u8) -> Self {
        let seed = [n; 32];
        let address = account_keypair(&seed).address();
        Self {
            seed,
            book: group_tab_book_path(dir, &address, "testnet"),
        }
    }

    fn address(&self) -> Address {
        account_keypair(&self.seed).address()
    }

    fn import(&self, text: &str) {
        let results = import_codes(&self.book, &self.seed, text, false, None).unwrap();
        assert!(results.iter().all(Result::is_ok), "{results:?}");
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-desktop-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    dir
}

fn xcr(text: &str) -> Amount {
    parse_decimal_xcr(text).unwrap()
}

#[test]
fn each_device_shows_the_same_tab_and_agreeing_signs_one_entry() {
    let dir = temp_dir("group-tabs");
    let (sam, maya, jon) = (
        Device::new(&dir, 1),
        Device::new(&dir, 2),
        Device::new(&dir, 3),
    );
    assert!(build(&sam.book, &sam.seed).tabs.is_empty());

    let group = create_group(&maya.book, &maya.seed, "Lisbon", "Maya", 1_000).unwrap();
    let (at_sam, _) = join_group(&sam.book, &sam.seed, &group.to_invite(), "Sam").unwrap();
    let (at_jon, _) = join_group(&jon.book, &jon.seed, &at_sam.to_invite(), "Jon").unwrap();
    let roster = at_jon.to_invite();
    maya.import(&roster);
    sam.import(&roster);

    // Maya pays 90 for dinner, split evenly. Until Sam and Jon agree nobody owes anything.
    let everyone = SplitChoice::Even(vec![sam.address(), maya.address(), jon.address()]);
    let dinner = add_expense(
        &maya.book,
        &maya.seed,
        &group.id.to_hex(),
        xcr("90"),
        &everyone.spec(),
        "dinner",
        2_000,
    )
    .unwrap();
    sam.import(&dinner.to_code());
    jon.import(&dinner.to_code());

    let view = build(&sam.book, &sam.seed);
    let tab = view.tab(&group.id).unwrap();
    assert_eq!(tab.name, "Lisbon");
    assert_eq!(tab.members.len(), 3);
    assert_eq!(tab.members.iter().filter(|m| m.me).count(), 1);
    assert_eq!((tab.counted, tab.my_net_bits), (0, 0));
    assert!(tab.my_payments.is_empty());
    let waiting = &tab.pending[0];
    assert!(waiting.waits_for_me && !waiting.mine);
    assert_eq!(waiting.my_share, Some(xcr("30")));
    assert_eq!(waiting.payer, "Maya");
    assert_eq!(
        waiting.summary,
        format!(
            "Maya paid {}, split evenly between 3: dinner",
            xcr("90").format_display()
        )
    );

    // Agreeing signs that entry only, and gives the short code to send back.
    let from_sam = agree_to(&sam.book, &sam.seed, &group.id, &waiting.id, None).unwrap();
    assert_eq!(from_sam.title, "Send this back to Maya");
    assert!(Countersignature::from_code(&from_sam.text).is_ok());
    assert!(!from_sam.qr_parts.is_empty());
    assert_eq!(
        agree_to(&sam.book, &sam.seed, &group.id, &waiting.id, None).unwrap_err(),
        "That entry isn't waiting for you."
    );
    let from_jon = agree_to(&jon.book, &jon.seed, &group.id, &waiting.id, None).unwrap();
    for device in [&sam, &maya, &jon] {
        device.import(&format!("{}\n{}", from_sam.text, from_jon.text));
    }

    // Jon pays 30 for a taxi he and Sam share, 10 and 20.
    let taxi = add_expense(
        &jon.book,
        &jon.seed,
        &group.id.to_hex(),
        xcr("30"),
        &SplitChoice::Exact(vec![(jon.address(), xcr("10")), (sam.address(), xcr("20"))]).spec(),
        "taxi",
        3_000,
    )
    .unwrap();
    sam.import(&taxi.to_code());
    let pending = build(&sam.book, &sam.seed).tab(&group.id).unwrap().pending[0].id;
    agree_to(&sam.book, &sam.seed, &group.id, &pending, None).unwrap();

    // Everyone exchanges everything; all three screens agree.
    let exports: Vec<String> = [&sam, &maya, &jon]
        .iter()
        .map(|p| export_tab(&p.book, &p.seed, &group.id.to_hex()).unwrap())
        .collect();
    for device in [&sam, &maya, &jon] {
        for export in &exports {
            device.import(export);
        }
    }
    let at = |p: &Device| build(&p.book, &p.seed).tab(&group.id).unwrap().clone();
    let (s, m, j) = (at(&sam), at(&maya), at(&jon));
    assert_eq!((s.counted, m.counted, j.counted), (2, 2, 2));
    assert_eq!(s.plan.len(), 2);
    assert_eq!(s.plan.len(), m.plan.len());
    assert!(s.pending.is_empty() && s.fewest);
    // Sam owes 30 for dinner and 20 for the taxi; Maya is owed 60; Jon owes 30 and is owed 20.
    assert_eq!(
        signed_amount(s.my_net_bits),
        format!("−{}", xcr("50").format_display())
    );
    assert_eq!(
        signed_amount(m.my_net_bits),
        format!("+{}", xcr("60").format_display())
    );
    assert_eq!(
        j.my_net_bits,
        -10 * (xcr_primitives::BITS_PER_CREDIT as i128)
    );
    assert_eq!(s.my_bundles, 1, "everything Sam owes goes in one payment");
    assert_eq!(s.my_total(), xcr("50"));
    assert!(m.my_payments.is_empty() && m.my_bundles == 0);
    assert_eq!(s.history.len(), 2);
    assert!(
        s.history[0].contains("taxi"),
        "newest first: {:?}",
        s.history
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_split_names_members_by_address_so_shared_names_cannot_be_mixed_up() {
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let mut group = Group::create("Flat", a, "Alex", 5, [9; 16]).unwrap();
    group.add_member(b, "Alex").unwrap();
    // By name core can't tell them apart; by address it can.
    assert!(parse_split(&group, "Alex,Alex").is_err());
    let even = SplitChoice::Even(vec![a, b]);
    assert_eq!(
        parse_split(&group, &even.spec()).unwrap(),
        Split::Equal(vec![a, b])
    );
    let exact = SplitChoice::Exact(vec![(a, xcr("0.000001")), (b, xcr("1234.5"))]);
    assert_eq!(
        parse_split(&group, &exact.spec()).unwrap(),
        Split::Exact(vec![(a, xcr("0.000001")), (b, xcr("1234.5"))])
    );
    // The screen tells the two apart as well.
    let names = super::view::member_names(&group);
    assert_ne!(names[&a], names[&b]);
    assert_eq!(names[&a], format!("Alex ({})", a.short_hex()));
}

#[test]
fn names_from_a_code_are_cleaned_before_they_are_shown() {
    let dir = temp_dir("group-tabs-hostile");
    let (sam, eve) = (Device::new(&dir, 4), Device::new(&dir, 5));
    // Core refuses line breaks in names, but not characters that reverse the text after them.
    let group = create_group(
        &eve.book,
        &eve.seed,
        "Trip\u{202e}",
        "\u{200b}Eve\u{202e}uoy sewo",
        1,
    )
    .unwrap();
    join_group(&sam.book, &sam.seed, &group.to_invite(), "Sam").unwrap();
    let view = build(&sam.book, &sam.seed);
    let tab = &view.tabs[0];
    assert_eq!(tab.name, "Trip");
    assert!(tab.members.iter().any(|m| m.name == "Eveuoy sewo"));
    for m in &tab.members {
        assert!(!m.name.contains(['\u{202e}', '\u{200b}']));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_book_that_cannot_be_read_is_said_so_and_left_alone() {
    let dir = temp_dir("group-tabs-damaged");
    let sam = Device::new(&dir, 6);
    create_group(&sam.book, &sam.seed, "Flat", "Sam", 1).unwrap();
    // Another wallet's seed can't open it, and the file is not replaced by an empty one.
    let before = std::fs::read(&sam.book).unwrap();
    let view = build(&sam.book, &[7; 32]);
    assert!(view.loaded && view.tabs.is_empty());
    assert!(view.error.unwrap().contains("can't be read"));
    assert_eq!(std::fs::read(&sam.book).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn books_are_kept_per_wallet_and_network() {
    let dir = std::path::Path::new("/data");
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let paths = [
        group_tab_book_path(dir, &a, "testnet"),
        group_tab_book_path(dir, &a, "mainnet"),
        group_tab_book_path(dir, &b, "testnet"),
    ];
    assert!(paths[0] != paths[1] && paths[0] != paths[2] && paths[1] != paths[2]);
    assert!(paths.iter().all(|p| p.starts_with(dir)));
}

#[test]
fn long_codes_are_shown_as_a_sequence_and_several_codes_as_text_only() {
    let short = ShareCode::new("t", "h", &[String::from("xcrgroup1_abc")]);
    assert_eq!(short.qr_parts, vec![String::from("xcrgroup1_abc")]);
    let long = ShareCode::new("t", "h", &[format!("xcrgroupiou1_{}", "A".repeat(7_000))]);
    assert!(long.qr_parts.len() > 1 && long.qr_parts.len() <= super::view::MAX_QR_PARTS);
    assert!(long.qr_parts.iter().all(|p| p.starts_with("xcrpart1_")));
    let two = ShareCode::new("t", "h", &[String::from("a"), String::from("b")]);
    assert!(two.qr_parts.is_empty());
    assert_eq!(two.text, "a\nb");
}

#[test]
fn refusals_written_for_the_command_line_are_put_in_the_apps_words() {
    let lost = std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no answer from the node, so the payment may or may not have gone through; run settle again to check (timed out)",
    );
    let said = plain_refusal(&lost);
    assert!(said.contains("Settle again to check") && !said.contains("run settle"));
    let shield = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "Your new-recipient shield stopped this payment: you have never paid this address. It can only leave as a cancellable send to the recipient's public address or @handle (`xcr-cli pay` and `xcr-cli send-cancellable` do that), which you can undo for 24 hours.",
    );
    let said = plain_refusal(&shield);
    assert!(said.contains("you have never paid this address.") && !said.contains("xcr-cli"));
}
