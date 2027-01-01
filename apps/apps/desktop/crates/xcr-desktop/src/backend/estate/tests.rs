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

//! Estate cards on the command thread: made in memory only, added one card or one part at a
//! time, and refused in plain words.

use std::sync::{Arc, Mutex};

use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

use super::super::dispatch::handle_command;
use super::super::{SharedUiState, UiSnapshot, UserCommand, guards_test_lock, read_state};
use super::EstateCommand;

#[test]
fn cards_are_made_in_memory_added_one_at_a_time_and_gone_at_lock() {
    let _guards = guards_test_lock();
    let dir = std::env::temp_dir().join(format!("xcr-desk-estate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let state: SharedUiState = Arc::new(Mutex::new(Arc::new(UiSnapshot::default())));
    let unlocked: Arc<Mutex<Option<UnlockedSeed>>> = Arc::new(Mutex::new(None));
    let bot: Arc<Mutex<Option<ZeroizingSeed>>> = Arc::new(Mutex::new(None));
    let port = Arc::new(Mutex::new(None));
    let run = |cmd| {
        handle_command(cmd, &dir, &state, &unlocked, &bot, &port, &port);
    };
    let toast = || {
        read_state(&state)
            .toast
            .as_ref()
            .map(|t| t.0.clone())
            .unwrap_or_default()
    };
    run(UserCommand::CreateOrSetupWallet {
        password: Some("a long password".into()),
        recovery_words: None,
    });
    let files_before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();

    run(UserCommand::Estate(EstateCommand::Make {
        threshold: 2,
        total: 3,
        letter: "The deeds are in the blue folder.".into(),
    }));
    let made = read_state(&state).estate.made.clone();
    assert_eq!(made.len(), 3);
    assert!(made.iter().all(|c| c.threshold == 2 && c.total == 3));
    assert!(toast().starts_with("3 estate cards made."));
    let files_after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(files_before, files_after, "cards are never written to disk");

    // The heir's side: one card, then the same card again.
    run(UserCommand::Estate(EstateCommand::AddCards(
        made[0].printable.clone(),
    )));
    assert_eq!(toast(), "Card added: 1 of 2. Add 1 more.");
    assert_eq!(read_state(&state).estate.still_needed(), Some(1));
    run(UserCommand::Estate(EstateCommand::AddCards(
        made[0].printable.clone(),
    )));
    assert_eq!(toast(), "Card 1 is already added.");
    assert_eq!(read_state(&state).estate.cards.len(), 1);

    // A card of another estate is refused now, not at the end.
    run(UserCommand::Estate(EstateCommand::Make {
        threshold: 2,
        total: 2,
        letter: String::new(),
    }));
    let other = read_state(&state).estate.made[1].printable.clone();
    run(UserCommand::Estate(EstateCommand::AddCards(other)));
    assert_eq!(
        toast(),
        "That card belongs to another estate than the cards already added."
    );
    run(UserCommand::Estate(EstateCommand::AddCards("hello".into())));
    let said = toast();
    assert!(said.starts_with("That isn't an estate card."), "{said}");

    // A card printed in parts can come in one part at a time.
    run(UserCommand::Estate(EstateCommand::Forget));
    assert_eq!(read_state(&state).estate.cards.len(), 0);
    run(UserCommand::Estate(EstateCommand::Make {
        threshold: 2,
        total: 3,
        letter: String::new(),
    }));
    let card = read_state(&state).estate.made[1].clone();
    if card.parts.len() > 1 {
        run(UserCommand::Estate(EstateCommand::AddCards(
            card.parts[0].clone(),
        )));
        assert_eq!(read_state(&state).estate.partial.map(|(h, _)| h), Some(1));
        assert!(read_state(&state).estate.cards.is_empty());
        for p in &card.parts[1..] {
            run(UserCommand::Estate(EstateCommand::AddCards(p.clone())));
        }
        let view = read_state(&state).estate.clone();
        assert_eq!(view.partial, None);
        assert_eq!(view.cards.len(), 1);
    }

    // Nothing of it outlives the lock.
    run(UserCommand::LockWallet);
    let view = read_state(&state).estate.clone();
    assert!(view.made.is_empty() && view.cards.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn card_errors_are_plain() {
    use xcr_sdk::estate_seal::EstateSealError as E;
    for e in [
        E::NotAnEstateCard,
        E::MalformedCard,
        E::ChecksumFailed,
        E::MixedEstates,
        E::DuplicateCard(2),
        E::IncompleteParts { have: 1, count: 3 },
        E::InsufficientCards {
            required: 3,
            supplied: 2,
        },
        E::IntegrityFailed,
    ] {
        let said = super::card_error(&e);
        assert!(said.ends_with('.'), "{said}");
        assert!(!said.contains('\u{2014}'), "{said}");
    }
}

#[test]
fn estate_types_debug_redact_secrets() {
    let opened = super::OpenedEstate {
        owner: xcr_primitives::Address::from_bytes([0x44; 32]),
        letter: String::from("Confidential heir instructions in safe"),
    };
    let dbg_opened = format!("{opened:?}");
    assert!(dbg_opened.contains("<redacted>"), "{dbg_opened}");
    assert!(
        !dbg_opened.contains("Confidential heir instructions"),
        "{dbg_opened}"
    );

    let card = super::MadeCard {
        index: 1,
        total: 3,
        threshold: 2,
        estate_id: String::from("abcd1234"),
        printable: String::from("xcrestate1_secretcardpayload"),
        parts: vec![String::from("xcrqr1_secretpartpayload")],
    };
    let dbg_card = format!("{card:?}");
    assert!(dbg_card.contains("<redacted>"), "{dbg_card}");
    assert!(!dbg_card.contains("secretcardpayload"), "{dbg_card}");
    assert!(!dbg_card.contains("secretpartpayload"), "{dbg_card}");
}
