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

use xcr_consensus::NetworkProfile;
use xcr_sdk::{decode_mnemonic_24, encode_century_rs_codeword, encode_mnemonic_24, lookup_word};

use super::phrase::{self, Options, Plan, Read};
use super::plate::{self, Cell, PlateProblem, Tally};
use super::search::{Outcome, Search};

fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    s
}

/// The plate's groups as typed: exactly what core prints, row by row.
fn typed(seed: &[u8; 32]) -> Vec<Cell> {
    let text = xcr_sdk::format_century_backup_plate(seed);
    assert_eq!(text.lines().count(), plate::ROWS);
    text.lines()
        .flat_map(|row| row.split('-').map(|g| plate::read_cell(g, false)))
        .collect()
}

#[test]
fn a_plate_round_trips_with_eight_groups_unreadable() {
    let s = seed();
    let mut cells = typed(&s);
    let lost = [0usize, 5, 11, 19, 27, 31, 34, 43];
    for &i in &lost {
        cells[i] = Cell::Unreadable;
    }
    let t = Tally::of(&cells);
    assert_eq!(t.spare_left(), Some(0));
    assert!(t.ready());
    let back = plate::rebuild(&cells).expect("8 unreadable groups rebuild");
    assert_eq!(back.words, encode_mnemonic_24(&s));
    assert_eq!(back.seed.as_bytes(), &s);
    assert_eq!(back.filled_in, lost);
    assert!(back.corrected.is_empty());

    cells[2] = Cell::Unreadable;
    assert_eq!(Tally::of(&cells).spare_left(), None);
    assert!(matches!(
        plate::rebuild(&cells),
        Err(PlateProblem::TooManyUnreadable(9))
    ));
}

#[test]
fn misread_groups_are_put_right_and_named() {
    let s = seed();
    let truth = encode_century_rs_codeword(&s);
    let mut cells = typed(&s);
    // 2 unreadable and 3 misread: 2 * 3 + 2 = 8, the most the spare groups cover.
    cells[1] = Cell::Unreadable;
    cells[40] = Cell::Unreadable;
    for i in [3usize, 17, 38] {
        cells[i] = Cell::Value(truth[i] ^ 0x5a);
    }
    let back = plate::rebuild(&cells).expect("within the spare room");
    assert_eq!(back.words, encode_mnemonic_24(&s));
    assert_eq!(back.filled_in, vec![1, 40]);
    assert_eq!(back.corrected, vec![3, 17, 38]);

    // One more misread is beyond it, and never gives a wrong wallet.
    cells[22] = Cell::Value(truth[22] ^ 0x11);
    assert!(plate::rebuild(&cells).is_err());
}

#[test]
fn a_plate_must_be_finished_before_it_is_read() {
    let mut cells = typed(&seed());
    cells[9] = Cell::Empty;
    assert_eq!(plate::rebuild(&cells).err(), Some(PlateProblem::Unfinished));
    assert_eq!(plate::read_cell("256", false), Cell::Invalid);
    assert_eq!(plate::read_cell("07", false), Cell::Value(7));
    assert_eq!(plate::read_cell("12a", false), Cell::Invalid);
    assert_eq!(plate::read_cell("", false), Cell::Empty);
    assert_eq!(plate::read_cell("123", true), Cell::Unreadable);
    let mut g = String::from("1a2-34");
    plate::clean_group(&mut g);
    assert_eq!(g, "123");
    assert_eq!(plate::place(0), (1, 1));
    assert_eq!(plate::place(43), (11, 4));
}

#[test]
fn a_whole_code_pastes_into_the_groups() {
    let s = seed();
    let uri = xcr_sdk::encode_century_backup_uri(&s);
    let cells = plate::parse_code(&uri).expect("core's own code");
    assert_eq!(cells, typed(&s));
    let damaged = uri.replacen("-", "-???-", 1);
    assert_eq!(
        plate::parse_code(&damaged),
        Err(plate::CodeProblem::Count(45))
    );
    let mut groups: Vec<String> = uri
        .trim_start_matches(xcr_sdk::CENTURY_BACKUP_URI_PREFIX)
        .split('-')
        .map(str::to_owned)
        .collect();
    groups[6] = "???".into();
    let with_gap = plate::parse_code(&groups.join(" ")).unwrap();
    assert_eq!(with_gap[6], Cell::Unreadable);
    groups[7] = "999".into();
    assert_eq!(
        plate::parse_code(&groups.join(" ")),
        Err(plate::CodeProblem::Group(7))
    );
}

fn options_for(words: &str, unknown: &[(usize, &str, Read)]) -> Vec<Options> {
    words
        .split_whitespace()
        .enumerate()
        .map(|(i, w)| match unknown.iter().find(|(p, _, _)| *p == i) {
            Some((_, text, read)) => phrase::options(text, *read),
            None => phrase::options(w, Read::Whole),
        })
        .collect()
}

fn indices(o: &[Options]) -> Vec<Vec<u16>> {
    o.iter().map(Options::indices).collect()
}

#[test]
fn one_missing_word_has_a_few_candidates_and_the_right_one_is_among_them() {
    let s = seed();
    let words = encode_mnemonic_24(&s);
    let list: Vec<&str> = words.split_whitespace().collect();
    let opts = options_for(&words, &[(6, "", Read::Missing)]);
    assert_eq!(phrase::plan(&opts), Plan::Show(2048));
    let out = Search::start(indices(&opts), None, vec![NetworkProfile::TestnetBeta]).wait();
    let Outcome::Fits(found, n) = out else {
        panic!("expected a list, got {out:?}");
    };
    // 2,048 words, 8 checksum bits: about 8 fit.
    assert!((1..=24).contains(&n), "{n} fit");
    assert_eq!(found.len(), n);
    assert!(found.iter().any(|c| c.words == words));
    for c in &found {
        assert!(decode_mnemonic_24(&c.words).is_ok(), "core disagrees");
        assert_eq!(c.filled.len(), 1);
        assert_eq!(c.filled[0].0, 6);
        assert_eq!(c.address.len(), 32);
        assert!(c.address.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    let right = found.iter().find(|c| c.words == words).unwrap();
    assert_eq!(right.filled[0].1, list[6]);
}

#[test]
fn the_last_word_missing_leaves_exactly_eight() {
    let words = encode_mnemonic_24(&seed());
    let opts = options_for(&words, &[(23, "", Read::Missing)]);
    let Outcome::Fits(found, n) =
        Search::start(indices(&opts), None, vec![NetworkProfile::Mainnet]).wait()
    else {
        panic!("expected a list");
    };
    // The last word is 3 seed bits and the 8 checksum bits: one fit per 3-bit value.
    assert_eq!(n, 8);
    assert!(found.iter().any(|c| c.words == words));
}

#[test]
fn a_recent_wallet_comes_first() {
    let s = xcr_sdk::new_master_seed();
    let words = encode_mnemonic_24(&s);
    let opts = options_for(&words, &[(11, "", Read::Missing)]);
    let Outcome::Fits(found, _) =
        Search::start(indices(&opts), None, vec![NetworkProfile::Mainnet]).wait()
    else {
        panic!("expected a list");
    };
    assert_eq!(found[0].words, words);
    assert!(found[0].recent);
}

#[test]
fn the_start_or_end_of_a_word_narrows_it_down() {
    let o = phrase::options("map", Read::Start);
    assert_eq!(o.count(), 32);
    assert!(
        o.indices()
            .iter()
            .all(|&i| phrase::word(i).starts_with("maple"))
    );
    let o = phrase::options("LEAF", Read::End);
    assert_eq!(o.count(), 64);
    assert!(
        o.indices()
            .iter()
            .all(|&i| phrase::word(i).ends_with("leaf"))
    );
    assert_eq!(
        phrase::options("orbitlo", Read::Start),
        Options::Known(lookup_word("orbitlock").unwrap())
    );
    assert_eq!(phrase::options("zzz", Read::Start), Options::NoMatch);
    assert_eq!(phrase::options("mapel", Read::Whole), Options::NotInList);
    assert_eq!(phrase::options("", Read::Missing), Options::Any);
    assert!(phrase::suggestions("mapel", Read::Whole, 12).contains(&"maple"));
    assert!(
        phrase::suggestions("cedarg", Read::Start, 12)
            .iter()
            .all(|w| w.starts_with("cedarg"))
    );

    // Two half-read words (the root of one, the ending of the other): at most 32 x 64
    // possible phrases, few enough to list.
    let words = encode_mnemonic_24(&seed());
    let list: Vec<&str> = words.split_whitespace().collect();
    let root = |w: &str| xcr_sdk::word_at(lookup_word(w).unwrap() & !31);
    let start = root(list[2]);
    let ending = &list[9][root(list[9]).len()..];
    let end = if ending.is_empty() { list[9] } else { ending };
    let opts = options_for(&words, &[(2, &start, Read::Start), (9, end, Read::End)]);
    assert!(
        matches!(phrase::plan(&opts), Plan::Show(_)),
        "{:?}",
        phrase::plan(&opts)
    );
    let Outcome::Fits(found, _) =
        Search::start(indices(&opts), None, vec![NetworkProfile::Mainnet]).wait()
    else {
        panic!("expected a list");
    };
    assert!(found.iter().any(|c| c.words == words));
}

#[test]
fn two_missing_words_need_an_address_and_find_the_one_that_matches() {
    let s = seed();
    let words = encode_mnemonic_24(&s);
    let both = options_for(&words, &[(4, "", Read::Missing), (15, "", Read::Missing)]);
    assert_eq!(phrase::plan(&both), Plan::NeedsAddress(2048 * 2048));
    let three = options_for(
        &words,
        &[
            (4, "", Read::Missing),
            (15, "", Read::Missing),
            (20, "", Read::Missing),
        ],
    );
    assert!(matches!(phrase::plan(&three), Plan::TooMany(_)));

    // The same search with each word's root known, to keep the test quick; the address is
    // the practice network's, and the list shows mainnet first.
    let list: Vec<&str> = words.split_whitespace().collect();
    let root = |w: &str| -> String {
        let i = lookup_word(w).unwrap();
        xcr_sdk::word_at(i & !31)
    };
    let (r4, r15) = (root(list[4]), root(list[15]));
    let opts = options_for(&words, &[(4, &r4, Read::Start), (15, &r15, Read::Start)]);
    let keys = xcr_sdk::network_seed(&s, NetworkProfile::TestnetBeta);
    let mine = xcr_sdk::account_keypair(&keys).address();
    let want = phrase::parse_address(&mine.short_hex()).unwrap();
    let out = Search::start(
        indices(&opts),
        Some(want),
        vec![NetworkProfile::Mainnet, NetworkProfile::TestnetBeta],
    )
    .wait();
    let Outcome::Matched(c) = out else {
        panic!("expected a match, got {out:?}");
    };
    assert_eq!(c.words, words);
    assert_eq!(c.network, NetworkProfile::TestnetBeta);
    assert_eq!(c.address, mine.short_hex());

    // An address no phrase has.
    let out = Search::start(
        indices(&opts),
        Some(vec![0, 0, 0, 0, 0, 0]),
        vec![NetworkProfile::Mainnet],
    )
    .wait();
    assert!(matches!(out, Outcome::NoAddressMatch(n) if n > 0));
}

#[test]
fn a_search_can_be_stopped() {
    let words = encode_mnemonic_24(&seed());
    let opts = options_for(&words, &[(0, "", Read::Missing), (1, "", Read::Missing)]);
    let search = Search::start(
        indices(&opts),
        Some(vec![1; 6]),
        vec![NetworkProfile::Mainnet],
    );
    assert_eq!(search.total(), 2048 * 2048);
    search.stop();
    assert_eq!(search.wait(), Outcome::Stopped);
}

#[test]
fn every_word_known_is_just_a_check() {
    let words = encode_mnemonic_24(&seed());
    let opts = options_for(&words, &[]);
    assert_eq!(phrase::plan(&opts), Plan::Check);
    let out = Search::start(indices(&opts), None, vec![NetworkProfile::Mainnet]).wait();
    assert!(matches!(out, Outcome::Fits(ref v, 1) if v[0].words == words));
    let mut swapped: Vec<&str> = words.split_whitespace().collect();
    swapped.swap(0, 1);
    let opts = options_for(&swapped.join(" "), &[]);
    let out = Search::start(indices(&opts), None, vec![NetworkProfile::Mainnet]).wait();
    assert_eq!(out, Outcome::NoneFit);
}

#[test]
fn addresses_are_read_as_the_app_shows_them() {
    assert_eq!(
        phrase::parse_address("address:0123456789ab"),
        Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab])
    );
    assert_eq!(
        phrase::parse_address(" ADDRESS:0123 4567 89AB "),
        Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab])
    );
    assert_eq!(
        phrase::parse_address(&"ab".repeat(32)).map(|v| v.len()),
        Some(32)
    );
    assert_eq!(phrase::parse_address("address:0123"), None);
    assert_eq!(phrase::parse_address("address:0123456789ag"), None);
    assert_eq!(phrase::parse_address("address/private:abc"), None);
}
