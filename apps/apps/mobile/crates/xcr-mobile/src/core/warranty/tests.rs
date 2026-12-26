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

//! The card's layout, word for word, and what is refused. Credits Desktop's `warranty` tests
//! pin the same strings and fingerprint, so both apps read each other's cards.

use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Hash32};
use xcr_wallet::DeedView;

use super::*;

/// 2026-12-04 and 2028-12-04 as day numbers.
const BOUGHT: u32 = 20_791;
const UNTIL: u32 = 21_522;

fn full() -> WarrantyCard {
    WarrantyCard {
        item: "Espresso machine EM-300".into(),
        reference: "SN 4471-220".into(),
        bought: BOUGHT,
        until: UNTIL,
        terms: "Repair or replacement for faults in normal use.".into(),
        shop: "@corner.xcr".into(),
        receipt: Some(Hash32([0xab; 32])),
        number: "3f9c1a2b7d4e".into(),
    }
}

const FULL_TEXT: &str = "Credits warranty card 1\n\
Item: Espresso machine EM-300\n\
Serial or order: SN 4471-220\n\
Bought: 2026-12-04\n\
Warranty until: 2028-12-04\n\
Terms: Repair or replacement for faults in normal use.\n\
Shop: @corner.xcr\n\
Receipt: abababababababababababababababababababababababababababababababab\n\
Card number: 3f9c1a2b7d4e";

const FULL_FINGERPRINT: &str = "64d9652f7f48f4db192ca22f934039117aba55109471bdaabe41e039141861a2";

fn deed_for(card: &WarrantyCard, collection: &str) -> DeedView {
    DeedView {
        id: Hash32([7; 32]),
        issuer: Address::from_bytes([5; 32]),
        holder: Address::from_bytes([6; 32]),
        collection: collection.into(),
        title: card.title().into(),
        content_hash: card.fingerprint(),
    }
}

#[test]
fn the_text_is_exactly_the_layout() {
    assert_eq!(parse_date("2026-12-04"), Some(BOUGHT));
    assert_eq!(parse_date("2028-12-04"), Some(UNTIL));
    assert_eq!(full().to_text(), FULL_TEXT);
    assert_eq!(full().fingerprint().to_hex(), FULL_FINGERPRINT);
    assert_eq!(full().fingerprint(), xcr_sdk::deed_content_hash(FULL_TEXT));
    // Optional lines are left out, not left empty.
    let bare = WarrantyCard {
        reference: String::new(),
        shop: String::new(),
        receipt: None,
        ..full()
    };
    assert_eq!(
        bare.to_text(),
        "Credits warranty card 1\nItem: Espresso machine EM-300\nBought: 2026-12-04\n\
         Warranty until: 2028-12-04\nTerms: Repair or replacement for faults in normal use.\n\
         Card number: 3f9c1a2b7d4e"
    );
    assert_eq!(
        share_text(&full(), &Hash32([0x11; 32])),
        format!("{FULL_TEXT}\nDeed id: {}", "11".repeat(32))
    );
}

#[test]
fn a_card_reads_back_as_it_was_written() {
    let read = read_card(FULL_TEXT).unwrap();
    assert_eq!(
        read,
        ReadCard {
            card: full(),
            deed_id: None
        }
    );
    let shared = share_text(&full(), &Hash32([0x11; 32]));
    let read = read_card(&shared).unwrap();
    assert_eq!(read.card, full());
    assert_eq!(read.deed_id, Some(Hash32([0x11; 32])));
    // What copy and paste adds is ignored, and the text is still the same card.
    let messy = format!("\r\n  {}\r\n\r\n", shared.replace('\n', "\r\n   "));
    assert_eq!(read_card(&messy).unwrap().card.to_text(), FULL_TEXT);
    let bare = WarrantyCard {
        reference: String::new(),
        shop: String::new(),
        receipt: None,
        ..full()
    };
    assert_eq!(read_card(&bare.to_text()).unwrap().card, bare);
}

#[test]
fn tampered_or_damaged_text_is_refused() {
    // A changed word still reads, but no longer matches the deed the shop issued.
    let deed = deed_for(&full(), COLLECTION);
    assert_eq!(judge(&full(), &deed), Verdict::Genuine);
    for (from, to) in [
        ("2028-12-04", "2029-12-04"),
        ("EM-300", "EM-310"),
        ("@corner.xcr", "@c0rner.xcr"),
        ("3f9c1a2b7d4e", "3f9c1a2b7d4f"),
        ("faults", "any faults"),
    ] {
        let forged = read_card(&FULL_TEXT.replace(from, to)).unwrap().card;
        assert_eq!(
            judge(&forged, &deed),
            Verdict::TextDiffers,
            "{from} -> {to}"
        );
    }
    // A line missing, moved or added; hidden or control characters; upper-case hex; dates
    // that aren't real or run backwards: not a card at all.
    let damaged = [
        FULL_TEXT.replace(
            "Terms: Repair or replacement for faults in normal use.\n",
            "",
        ),
        FULL_TEXT.replace(
            "Item: Espresso machine EM-300\nSerial or order: SN 4471-220",
            "Serial or order: SN 4471-220\nItem: Espresso machine EM-300",
        ),
        format!("{FULL_TEXT}\nNote: also covers water damage"),
        FULL_TEXT.replace("EM-300", "EM\u{202e}-300"),
        FULL_TEXT.replace("EM-300", "EM\u{7}300"),
        FULL_TEXT.replace("SN 4471", "SN  4471"),
        FULL_TEXT.replace("abab", "ABAB"),
        FULL_TEXT.replace("3f9c1a2b7d4e", "3f9c1a2b7d4"),
        FULL_TEXT.replace("2026-12-04", "2026-02-30"),
        FULL_TEXT.replace("Bought: 2026-12-04", "Bought: 2029-01-01"),
        FULL_TEXT.replace("2028-12-04", "2052-12-05"),
        FULL_TEXT.replace("Shop: @corner.xcr", "Shop: corner.xcr"),
        FULL_TEXT.replace("Espresso machine EM-300", &"x".repeat(ITEM_BYTES + 1)),
        format!("{FULL_TEXT}\nDeed id: 1234"),
    ];
    for t in damaged {
        assert_eq!(read_card(&t), Err(CardError::Damaged), "{t}");
    }
    assert_eq!(read_card("xcrclaim1_00"), Err(CardError::NotACard));
    assert_eq!(read_card(""), Err(CardError::NotACard));
    assert_eq!(
        read_card(&FULL_TEXT.replace("card 1", "card 2")),
        Err(CardError::Newer)
    );
    assert_eq!(
        read_card(&format!("{FULL_TEXT}{}", " ".repeat(MAX_TEXT_BYTES))),
        Err(CardError::TooLong)
    );
}

#[test]
fn another_kind_of_deed_or_signature_is_not_a_card() {
    // The same text issued as a deed in another collection is not a warranty card.
    assert_eq!(
        judge(&full(), &deed_for(&full(), "EXPO-2027")),
        Verdict::NotAWarranty
    );
    // The fingerprint is the deed-content hash and nothing else: the same words committed
    // under another tag (an endorsement's claim, an ownership challenge) don't match it.
    let text = full().to_text();
    for tag in [
        "XCR.ENDORSE.CLAIM.V1",
        "XCR.ADDRESS_OWNERSHIP.V1",
        "XCR.APP.WARRANTY_BOOK.V1",
    ] {
        let mut deed = deed_for(&full(), COLLECTION);
        deed.content_hash = domain_hash(tag, &[text.as_bytes()]);
        assert_eq!(judge(&full(), &deed), Verdict::TextDiffers, "{tag}");
    }
    let mut deed = deed_for(&full(), COLLECTION);
    deed.content_hash = xcr_sdk::compute_claim_commitment(&text, &[0; 16]);
    assert_eq!(judge(&full(), &deed), Verdict::TextDiffers);
}

#[test]
fn a_card_covers_its_days_and_then_ends() {
    let c = full();
    assert_eq!(c.standing(BOUGHT - 1), Standing::NotYet);
    assert_eq!(c.standing(BOUGHT), Standing::Covered(UNTIL - BOUGHT));
    assert_eq!(c.standing(UNTIL), Standing::Covered(0));
    assert_eq!(c.standing(UNTIL + 3), Standing::Ended(3));
    assert_eq!(c.standing_words(BOUGHT), "In warranty until 2028-12-04");
    assert_eq!(
        c.standing_words(UNTIL),
        "In warranty until the end of today"
    );
    assert_eq!(c.standing_words(UNTIL + 1), "Warranty ended on 2028-12-04");
    assert_eq!(c.standing_words(BOUGHT - 1), "Starts on 2026-12-04");
}

#[test]
fn dates_are_real_dates() {
    assert_eq!(date_text(BOUGHT), "2026-12-04");
    assert_eq!(parse_date(" 2026-12-04 "), Some(BOUGHT));
    for bad in [
        "2026-2-4",
        "2026-02-30",
        "2026-13-01",
        "04/12/2026",
        "1969-12-31",
        "",
        "2026-12-04x",
    ] {
        assert_eq!(parse_date(bad), None, "{bad}");
    }
    assert_eq!(add_years(BOUGHT, 2), UNTIL);
    let leap = parse_date("2028-02-29").unwrap();
    assert_eq!(date_text(add_years(leap, 1)), "2029-02-28");
    assert_eq!(date_text(add_years(leap, 4)), "2032-02-29");
}

fn draft() -> Draft {
    Draft {
        customer: "@maya.xcr".into(),
        item: "  Espresso machine\tEM-300 ".into(),
        reference: "SN 4471-220".into(),
        bought: "2026-12-04".into(),
        years: 2,
        until: String::new(),
        terms: "Repair or replacement for faults in normal use.".into(),
        receipt: Some(Hash32([0xab; 32])),
        number: "3f9c1a2b7d4e".into(),
    }
}

#[test]
fn the_form_says_what_is_missing_and_makes_the_card() {
    let me = Address::from_bytes([0x3a; 32]);
    let plan = plan_issue(&draft(), "@corner.xcr", &me, BOUGHT).unwrap();
    assert_eq!(plan.customer, "@maya.xcr");
    assert_eq!(plan.card, full());
    let err = |f: fn(&mut Draft)| {
        let mut d = draft();
        f(&mut d);
        plan_issue(&d, "@corner.xcr", &me, BOUGHT).unwrap_err()
    };
    assert_eq!(err(|d| d.customer.clear()), "Enter the customer");
    assert_eq!(
        err(|d| d.customer = "address/private:abc".into()),
        "Use the customer's @handle or public address"
    );
    assert_eq!(
        err(|d| d.customer = xcr_crypto::format_payable_address(&Address::from_bytes([0x3a; 32]))),
        "That's this wallet: enter the customer"
    );
    assert_eq!(err(|d| d.item = " ".into()), "Name the item");
    assert_eq!(
        err(|d| d.item = "é".repeat(25)),
        "Shorten the item to 48 letters"
    );
    assert_eq!(
        err(|d| d.reference = "x".repeat(41)),
        "Shorten the serial or order to 40"
    );
    assert_eq!(
        err(|d| d.bought = "4 Dec".into()),
        "Enter the date bought, like 2026-12-04"
    );
    assert_eq!(
        err(|d| d.bought = "2026-12-05".into()),
        "The date bought is after today"
    );
    assert_eq!(
        err(|d| {
            d.years = 0;
            d.until = "2026-12-03".into();
        }),
        "The end date is before the date bought"
    );
    assert_eq!(
        err(|d| {
            d.years = 0;
            d.until = "2060-01-01".into();
        }),
        "Pick 25 years or less"
    );
    assert_eq!(err(|d| d.terms.clear()), "Write the terms");
    assert_eq!(
        err(|d| d.terms = "x".repeat(281)),
        "Shorten the terms to 280 letters"
    );
    // A typed end date, no shop handle, no reference.
    let mut d = draft();
    d.years = 0;
    d.until = "2027-06-30".into();
    d.reference.clear();
    let plan = plan_issue(&d, "", &me, BOUGHT).unwrap();
    assert_eq!(date_text(plan.card.until), "2027-06-30");
    assert!(plan.card.shop.is_empty() && plan.card.reference.is_empty());
}

#[test]
fn the_book_is_sealed_for_its_wallet() {
    let dir = std::env::temp_dir().join(format!("xcr-mobile-warranty-book-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (seed, other) = ([1u8; 32], [2u8; 32]);
    let me = Address::from_bytes([1; 32]);
    let path = book_file(&dir, &me, "practice");
    assert_eq!(
        path.file_name().unwrap(),
        "warranties-01010101010101010101010101010101-practice.dat"
    );
    assert_eq!(
        WarrantyBook::load(&path, &seed).unwrap(),
        WarrantyBook::default()
    );

    let mut book = WarrantyBook::default();
    book.keep(HeldCard {
        deed_id: Hash32([7; 32]),
        issuer: Address::from_bytes([5; 32]),
        card: full(),
        saved_unix: 10,
    });
    book.add_issued(IssuedCard {
        deed_id: Hash32([8; 32]),
        customer: "@maya.xcr".into(),
        card: WarrantyCard {
            number: "000000000001".into(),
            ..full()
        },
        issued_unix: 11,
        void: None,
    });
    assert!(book.void(&Hash32([8; 32]), "Returned\nfor a\u{202e} refund", 12));
    assert!(!book.void(&Hash32([7; 32]), "not ours", 12));
    book.save(&path, &seed).unwrap();
    let back = WarrantyBook::load(&path, &seed).unwrap();
    assert_eq!(back, book);
    assert_eq!(
        back.void_note(&Hash32([8; 32])).unwrap().note,
        "Returned for a refund"
    );
    assert_eq!(back.deed_for(&full()), Some(Hash32([7; 32])));
    // Nothing in the file reads as the card, and another wallet's seed can't open it (and so
    // never overwrites it with an empty book).
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(8).any(|w| w == b"Espresso"));
    assert!(WarrantyBook::load(&path, &other).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_contact_is_named_by_address_only() {
    let shop = Address::from_bytes([0x5c; 32]);
    let full_hex = xcr_primitives::hex_encode(shop.as_bytes());
    let contacts = [
        ("Corner\u{202e} Shop", full_hex.as_str()),
        ("Impostor", "@corner.xcr"),
    ];
    assert_eq!(
        contact_name(contacts.iter().copied(), &shop),
        Some(String::from("Corner Shop"))
    );
    assert_eq!(
        contact_name(contacts.iter().copied(), &Address::from_bytes([1; 32])),
        None
    );
}

#[test]
fn a_decoy_sessions_warranties_stay_in_their_own_folder() {
    let dir =
        std::env::temp_dir().join(format!("xcr-mobile-warranty-decoy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let paths = crate::core::storage::Paths::new(dir.clone());
    let wallet = Address::from_bytes([3; 32]);
    let real = book_file(&paths.data(), &wallet, "mainnet");
    assert!(real.starts_with(&dir));
    paths.begin_decoy();
    let decoy = book_file(&paths.data(), &wallet, "mainnet");
    assert!(!decoy.starts_with(&dir), "{}", decoy.display());
    let mut book = WarrantyBook::default();
    book.keep(HeldCard {
        deed_id: Hash32([7; 32]),
        issuer: Address::from_bytes([5; 32]),
        card: full(),
        saved_unix: 10,
    });
    book.save(&decoy, &[0x41; 32]).unwrap();
    assert!(decoy.exists());
    assert!(paths.end_decoy());
    assert!(!decoy.exists());
    assert!(!real.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
