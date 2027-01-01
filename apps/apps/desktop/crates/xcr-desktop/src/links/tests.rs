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

//! What a start of the app does with its command line, and the inbox links wait in.

use super::{Inbox, Launch, launch, refusal_code, refusal_from_code};
use crate::pay_link::{LinkError, parse_link};

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn the_command_line_still_does_what_it_did() {
    assert_eq!(launch(&args(&[])), Launch::App { link: None });
    assert_eq!(launch(&args(&["--tab", "pay"])), Launch::App { link: None });
    assert_eq!(
        launch(&args(&["--tab=security"])),
        Launch::App { link: None }
    );
    assert_eq!(launch(&args(&["--version"])), Launch::Version);
    assert_eq!(launch(&args(&["-V"])), Launch::Version);
    assert_eq!(launch(&args(&["version"])), Launch::Version);
    assert_eq!(
        launch(&args(&["--install-cli"])),
        Launch::InstallCli { replace: false }
    );
    assert_eq!(
        launch(&args(&["--install-cli", "--replace"])),
        Launch::InstallCli { replace: true }
    );
}

#[test]
fn a_link_is_the_argument_the_system_passes() {
    for link in [
        "xcr:@maya.xcr?chips=2500",
        "https://xcr-credits.com/pay#xcr%3A%40maya.xcr",
        // Anything else in that place is still read as a link, and refused in plain words.
        "https://evil.example/",
        "",
    ] {
        assert_eq!(
            launch(&args(&[link])),
            Launch::App { link: Some(link) },
            "{link}"
        );
    }
    // A screen named on the line before it doesn't hide it.
    assert_eq!(
        launch(&args(&["--tab", "home", "xcr:@maya.xcr"])),
        Launch::App {
            link: Some("xcr:@maya.xcr")
        }
    );
}

#[test]
fn a_link_that_breaks_out_of_its_quotes_can_do_nothing_else() {
    // On Windows the system runs `"xcr-desktop.exe" "%1"`; a link with a quote in it would
    // turn the rest of itself into more arguments. They are never acted on.
    for line in [
        &["xcr:@maya.xcr", "--install-cli", "--replace"][..],
        &["xcr:@maya.xcr", "--version"],
        &["xcr:x", "version"],
        &["xcr:x", "--tab", "settings"],
    ] {
        assert!(
            matches!(launch(&args(line)), Launch::App { link: Some(_) }),
            "{line:?}"
        );
    }
    // Only the first link counts.
    assert_eq!(
        launch(&args(&["xcr:@a.xcr", "xcr:@b.xcr"])),
        Launch::App {
            link: Some("xcr:@a.xcr")
        }
    );
}

#[test]
fn every_refusal_crosses_between_starts_as_a_word() {
    for e in [
        LinkError::CashLink,
        LinkError::NotPaymentRequest,
        LinkError::TooLong,
        LinkError::Damaged,
        LinkError::HiddenCharacters,
        LinkError::UnknownRecipient,
    ] {
        assert_eq!(refusal_from_code(refusal_code(e)), e);
        assert!(refusal_code(e).bytes().all(|b| b.is_ascii_lowercase()));
    }
    assert_eq!(refusal_from_code("anything"), LinkError::NotPaymentRequest);
}

#[test]
fn the_inbox_keeps_the_newest_link_and_takes_it_once() {
    let inbox = Inbox::default();
    assert!(inbox.take().is_none());
    inbox.put(parse_link("xcr:@first.xcr"));
    inbox.put(parse_link("xcr:@maya.xcr?chips=5"));
    let got = inbox.take().unwrap().unwrap();
    assert_eq!(got.recipient, "@maya.xcr");
    assert!(inbox.take().is_none());
    // Attaching the window afterwards is fine, before or after a link arrives.
    let ctx = eframe::egui::Context::default();
    inbox.attach(&ctx);
    inbox.put(parse_link("xcr://claim#00"));
    assert_eq!(inbox.take().unwrap(), Err(LinkError::CashLink));
}

#[test]
fn links_from_any_thread_never_panic() {
    // Later starts arrive on the listening thread while the window draws on its own.
    let inbox = Inbox::default();
    inbox.attach(&eframe::egui::Context::default());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let inbox = inbox.clone();
            std::thread::spawn(move || {
                inbox.put(parse_link(&format!("xcr:@maya.xcr?chips={}", i + 1)));
                inbox.put(parse_link("xcr://claim#00"));
                let _ = inbox.take();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn a_request_is_checked_by_the_recipient_it_names() {
    use super::named_recipient;
    assert_eq!(
        named_recipient("xcr:@maya.xcr?chips=5&memo=Lunch"),
        "@maya.xcr"
    );
    assert_eq!(
        named_recipient(" xcr:address:9f2c41aa0b7e "),
        "address:9f2c41aa0b7e"
    );
    // Typed recipients are left exactly as they were.
    assert_eq!(named_recipient(" @maya.xcr "), "@maya.xcr");
    assert_eq!(named_recipient("@bob@shop.example"), "@bob@shop.example");
    assert_eq!(
        named_recipient("address:9f2c41aa0b7e"),
        "address:9f2c41aa0b7e"
    );
}
