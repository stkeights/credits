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

use super::*;

const MAIN: Network = Network::Mainnet;

fn payment(text: &str) -> PaymentRequest {
    match classify(text, MAIN) {
        Scanned::Payment(p) => p,
        other => panic!("{text}: {other:?}"),
    }
}

fn unsupported(text: &str) -> String {
    match classify(text, MAIN) {
        Scanned::Unsupported(why) => why,
        other => panic!("{text}: {other:?}"),
    }
}

#[test]
fn credits_text_passes_through_untouched() {
    for text in [
        "address:abc",
        "xcr:address:abc?amount=5",
        "address/private:abc",
        "@sam.xcr",
        "xcr://claim#abc",
        "XCR1_ABC",
    ] {
        assert_eq!(classify(text, MAIN), Scanned::Credits(text.into()));
    }
    assert_eq!(classify("  ", MAIN), Scanned::Unknown);
    assert_eq!(classify("hello world", MAIN), Scanned::Unknown);
    assert_eq!(
        classify("Xcr1111111111111111111111111111111111111111", MAIN),
        Scanned::Unknown
    );
    assert_eq!(classify("https://example.com/pay", MAIN), Scanned::Unknown);
    unsupported("solana:DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F");
}

#[test]
fn lightning_invoices() {
    let invoice = format!("lnbc2500u1p{}", "q".repeat(120));
    assert_eq!(
        classify(&invoice, MAIN),
        Scanned::Lightning(invoice.clone())
    );
    assert_eq!(
        classify(&invoice.to_ascii_uppercase(), MAIN),
        Scanned::Lightning(invoice.to_ascii_uppercase())
    );
    assert_eq!(
        classify(&format!("lightning:{invoice}"), MAIN),
        Scanned::Lightning(invoice.clone())
    );
    assert!(matches!(
        classify("lightning:hello", MAIN),
        Scanned::Unsupported(_)
    ));
    // A Bitcoin link with a Lightning alternative keeps both.
    let p = payment(&format!(
        "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.0015&lightning={invoice}"
    ));
    assert_eq!(p.chain, Some(ChainId::Bitcoin));
    assert_eq!(p.amount, Some(150_000));
    assert_eq!(p.lightning, Some(invoice));
}

#[test]
fn bitcoin_and_litecoin() {
    for (text, chain) in [
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            ChainId::Bitcoin,
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            ChainId::Bitcoin,
        ),
        ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", ChainId::Bitcoin),
        ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", ChainId::Bitcoin),
        (
            "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
            ChainId::Litecoin,
        ),
    ] {
        let p = payment(text);
        assert_eq!(p.chain, Some(chain), "{text}");
        assert_eq!(p.asset, Some(chain.native_asset()));
        assert_eq!(p.recipient, text);
        assert_eq!(p.amount, None);
    }
    let p = payment("litecoin:ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25?amount=1.5&label=Shop");
    assert_eq!(
        (p.chain, p.amount),
        (Some(ChainId::Litecoin), Some(150_000_000))
    );
    assert_eq!(p.label.as_deref(), Some("Shop"));
    // A Litecoin address in a Bitcoin link, a test address on mainnet, a required unknown.
    unsupported("bitcoin:ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25");
    unsupported("bitcoin:tb1qe26kwdaskhqq8ud570razgvzuanmtg5emg37ln");
    unsupported("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?req-foo=1");
    unsupported("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1.123456789");
    assert_eq!(
        classify("tb1qe26kwdaskhqq8ud570razgvzuanmtg5emg37ln", MAIN),
        Scanned::Unknown
    );
    let practice = classify(
        "tb1qe26kwdaskhqq8ud570razgvzuanmtg5emg37ln",
        Network::Practice,
    );
    assert!(matches!(practice, Scanned::Payment(p) if p.chain == Some(ChainId::Bitcoin)));
}
