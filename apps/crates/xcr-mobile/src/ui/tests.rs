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

//! Every non-ASCII character in the UI must exist in the bundled fonts.

/// Every non-ASCII character in the UI must exist in the fonts the app embeds, or it
/// renders as an empty box on the phone.
#[test]
fn every_ui_glyph_is_in_the_bundled_fonts() {
    let sources = [
        include_str!("mod.rs"),
        include_str!("chrome.rs"),
        include_str!("nav.rs"),
        include_str!("open.rs"),
        include_str!("platform.rs"),
        include_str!("shell.rs"),
        include_str!("shell_tests.rs"),
        include_str!("tests.rs"),
        include_str!("backup.rs"),
        include_str!("bundle.rs"),
        include_str!("convert.rs"),
        include_str!("external.rs"),
        include_str!("external/asset.rs"),
        include_str!("external/settings.rs"),
        include_str!("../core/controller/external.rs"),
        include_str!("grow.rs"),
        include_str!("home.rs"),
        include_str!("activity_words.rs"),
        include_str!("onboarding.rs"),
        include_str!("ownership.rs"),
        include_str!("p2p.rs"),
        include_str!("pay.rs"),
        include_str!("payments/mod.rs"),
        include_str!("payments/covered_fees.rs"),
        include_str!("payments/limited_keys.rs"),
        include_str!("payments/local_currency.rs"),
        include_str!("payments/pay_buttons.rs"),
        include_str!("payments/presigned.rs"),
        include_str!("payments/presigned_later.rs"),
        include_str!("payments/trade_keys.rs"),
        include_str!("payments/tests.rs"),
        include_str!("payments/cash_links.rs"),
        include_str!("payments/cash_links/claim.rs"),
        include_str!("payments/metered.rs"),
        include_str!("payments/metered/cash.rs"),
        include_str!("payments/shared.rs"),
        include_str!("payments/links_tests.rs"),
        include_str!("payments/cheques_tests.rs"),
        include_str!("payments/keys_tests.rs"),
        include_str!("payments/dates_tests.rs"),
        include_str!("../core/controller/cash_links.rs"),
        include_str!("../core/controller/metered.rs"),
        include_str!("../core/controller/metered/book.rs"),
        include_str!("../core/controller/presigned_later.rs"),
        include_str!("../core/controller/trade_keys.rs"),
        include_str!("../core/controller/trade_words.rs"),
        include_str!("receive.rs"),
        include_str!("scan.rs"),
        include_str!("send.rs"),
        include_str!("settings.rs"),
        include_str!("sheet.rs"),
        include_str!("together/mod.rs"),
        include_str!("together/burn.rs"),
        include_str!("together/held.rs"),
        include_str!("together/pledges.rs"),
        include_str!("together/polls.rs"),
        include_str!("../core/controller/together.rs"),
        include_str!("trade.rs"),
        include_str!("wallet_move.rs"),
        include_str!("widgets.rs"),
        include_str!("you.rs"),
        include_str!("cancellable.rs"),
        include_str!("../core/controller/cancellable.rs"),
        include_str!("family.rs"),
        include_str!("offline.rs"),
        include_str!("../core/controller/offline.rs"),
        include_str!("outbox.rs"),
        include_str!("home_node.rs"),
        include_str!("../core/home_node.rs"),
        include_str!("../core/controller/home_node.rs"),
        include_str!("lightning/mod.rs"),
        include_str!("lightning/payer.rs"),
        include_str!("lightning/maker.rs"),
        include_str!("../core/lightning/mod.rs"),
        include_str!("../core/lightning/code.rs"),
        include_str!("../core/lightning/book.rs"),
        include_str!("../core/controller/lightning.rs"),
        include_str!("../core/controller/outbox.rs"),
        include_str!("../core/outbox.rs"),
        include_str!("safety/mod.rs"),
        include_str!("safety/alerts.rs"),
        include_str!("safety/contacts.rs"),
        include_str!("safety/duress.rs"),
        include_str!("safety/envelopes.rs"),
        include_str!("safety/legacy.rs"),
        include_str!("safety/send.rs"),
        include_str!("safety/shamir.rs"),
        include_str!("safety/tests.rs"),
        include_str!("safety/vault.rs"),
        include_str!("../core/controller/safety.rs"),
        include_str!("../core/controller/safety/commands.rs"),
        include_str!("../core/controller/safety/duress.rs"),
        include_str!("../core/controller/safety/legacy.rs"),
        include_str!("../core/controller/safety/shamir.rs"),
        include_str!("../core/controller/safety/tests.rs"),
        include_str!("../core/controller/safety/vault.rs"),
        include_str!("../core/controller/safety/view.rs"),
        include_str!("merchant.rs"),
        include_str!("../core/controller.rs"),
        include_str!("../core/controller/command.rs"),
        include_str!("../core/controller/dispatch.rs"),
        include_str!("../core/controller/payments.rs"),
        include_str!("../core/controller/poller.rs"),
        include_str!("../core/controller/send.rs"),
        include_str!("../core/controller/session.rs"),
        include_str!("../core/controller/settings.rs"),
        include_str!("../core/controller/shared.rs"),
        include_str!("../core/controller/swaps.rs"),
        include_str!("../core/controller/trade.rs"),
        include_str!("../core/controller/wallet_move.rs"),
        include_str!("../core/demo.rs"),
        include_str!("../core/mod.rs"),
        // Licence texts shown in Settings.
        include_str!("../../assets/licences.txt"),
        include_str!("../../assets/APACHE-2.0.txt"),
    ];
    let ctx = egui::Context::default();
    xcr_ui::install_fonts(&ctx);
    let _ = ctx.run(Default::default(), |_| {});
    let font = egui::FontId::proportional(16.0);
    let mut missing: Vec<char> = sources
        .iter()
        .copied()
        .chain(xcr_sdk::SDK_UI_MESSAGE_SOURCES.iter().map(|(_, s)| *s))
        .chain(xcr_wallet::CLI_UI_MESSAGE_SOURCES.iter().map(|(_, s)| *s))
        .chain(xcr_multichain::UI_MESSAGE_SOURCES.iter().map(|(_, s)| *s))
        .flat_map(|s| {
            s.lines()
                // Doc comments never reach the screen.
                .filter(|l| !l.trim_start().starts_with("//"))
                .flat_map(str::chars)
                .collect::<Vec<_>>()
        })
        .filter(|c| !c.is_ascii() && *c != '\u{200d}')
        .filter(|c| !ctx.fonts(|f| f.has_glyph(&font, *c)))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    assert!(
        missing.is_empty(),
        "glyphs missing from the embedded fonts: {missing:?}"
    );
}

/// "Loading…", never "Loading...": what the app is still doing ends in the one ellipsis
/// character, which reads as one mark and doesn't break across lines. Every source file of the
/// app is read, so a new screen can't slip past a list.
#[test]
fn waiting_words_end_in_one_ellipsis_character() {
    fn rust_files(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("source folder").flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(root, &path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source file");
                let name = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                out.push((name, text));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &root, &mut files);
    let shared = xcr_multichain::UI_MESSAGE_SOURCES
        .iter()
        .map(|(name, src)| ((*name).to_owned(), (*src).to_owned()));
    // Spelt out, so this test doesn't find itself.
    let dots = ".".repeat(3);
    let mut found = Vec::new();
    for (name, src) in files.into_iter().chain(shared) {
        for (n, line) in src.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            // Only text inside string literals.
            if line
                .split('"')
                .skip(1)
                .step_by(2)
                .any(|t| t.contains(&dots))
            {
                found.push(format!("{name}:{}", n + 1));
            }
        }
    }
    assert!(found.is_empty(), "three dots for an ellipsis: {found:#?}");
}
