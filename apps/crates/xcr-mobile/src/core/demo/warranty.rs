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

//! The demo wallet's warranty cards: two it holds (one still covered,
//! one ended), a warranty deed whose text hasn't arrived, and two it issued as a shop, one
//! marked void.

use xcr_cli::deeds_and_endorsements::DeedView;
use xcr_types::{Address, Hash32};

use crate::core::Network;
use crate::core::warranty::{
    COLLECTION, HeldCard, HeldRow, IssuedCard, VoidNote, WarrantyCard, WarrantyView, add_years,
    today,
};

/// A sample card bought `ago` days before today, covered for `years`.
pub fn card(item: &str, reference: &str, ago: u32, years: u32, number: &str) -> WarrantyCard {
    let bought = today().saturating_sub(ago);
    WarrantyCard {
        item: item.into(),
        reference: reference.into(),
        bought,
        until: add_years(bought, years),
        terms: "Repair or replacement for faults in normal use. Bring the item and this card."
            .into(),
        shop: "@corner.xcr".into(),
        receipt: None,
        number: number.into(),
    }
}

/// The demo wallet's warranty cards.
pub fn demo_warranties(me: Address, mode: Network) -> WarrantyView {
    let shop = Address::from_bytes([0x5c; 32]);
    let held = |id: u8, card: WarrantyCard| HeldRow {
        held: HeldCard {
            deed_id: Hash32([id; 32]),
            issuer: shop,
            card,
            saved_unix: 1_796_256_000,
        },
        still_held: Some(true),
    };
    let issued = |id: u8, customer: &str, card: WarrantyCard, void: bool| IssuedCard {
        deed_id: Hash32([id; 32]),
        customer: customer.into(),
        card,
        issued_unix: 1_796_256_000,
        void: void.then(|| VoidNote {
            at_unix: 1_796_300_000,
            note: "Returned for a refund".into(),
        }),
    };
    let waiting = DeedView {
        id: Hash32([0xa3; 32]),
        issuer: Address::from_bytes([0x6d; 32]),
        holder: me,
        collection: COLLECTION.into(),
        title: "Kettle KX-2".into(),
        content_hash: Hash32([0xa4; 32]),
    };
    WarrantyView {
        loaded_for: Some((me, mode)),
        held: vec![
            held(
                0xa1,
                card(
                    "Espresso machine EM-300",
                    "SN 4471-220",
                    40,
                    2,
                    "3f9c1a2b7d4e",
                ),
            ),
            held(0xa2, card("Bike lights", "", 800, 1, "0b5d6e7f8091")),
        ],
        waiting: vec![waiting],
        issued: vec![
            issued(
                0xb1,
                "@maya.xcr",
                card("Desk lamp", "Order 1043", 3, 1, "aa01bb02cc03"),
                false,
            ),
            issued(
                0xb2,
                "@sam.xcr",
                card("Headphones H7", "SN 88-1201", 60, 2, "dd04ee05ff06"),
                true,
            ),
        ],
        online: true,
        check: None,
        just_issued: None,
    }
}
