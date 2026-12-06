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
#[cfg(feature = "solana")]
const USDC_SOL: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
#[cfg(feature = "solana")]
const SOL_ADDR: &str = "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F";
#[cfg(feature = "evm")]
const EVM_ADDR: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
#[cfg(feature = "xrpl")]
const XRP_ADDR: &str = "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf";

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
    assert_eq!(classify("https://example.com/pay", MAIN), Scanned::Unknown);
    #[cfg(not(feature = "solana"))]
    {
        assert_eq!(
            classify("Xcr1111111111111111111111111111111111111111", MAIN),
            Scanned::Unknown
        );
        unsupported("solana:DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F");
    }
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

#[cfg(feature = "evm")]
#[test]
fn bare_evm_address_leaves_the_chain_to_the_user() {
    let p = payment(EVM_ADDR);
    assert_eq!((p.chain, p.asset), (None, None));
    assert_eq!(p.recipient, EVM_ADDR);
    // Lower case is accepted and shown back with its checksum.
    assert_eq!(payment(&EVM_ADDR.to_ascii_lowercase()).recipient, EVM_ADDR);
    assert!(unsupported("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed").contains("typing error"));
    assert_eq!(classify("0x1234", MAIN), Scanned::Unknown);
}

#[cfg(feature = "evm")]
#[test]
fn eip681_links() {
    let p = payment(&format!("ethereum:{EVM_ADDR}?value=2.014e18"));
    assert_eq!(
        p.asset,
        Some(ExternalAsset::Eth {
            chain: ChainId::Ethereum
        })
    );
    assert_eq!(p.amount, Some(2_014_000_000_000_000_000));

    let p = payment(&format!("ethereum:{EVM_ADDR}@8453"));
    assert_eq!(p.chain, Some(ChainId::Base));
    assert_eq!(p.amount, None);

    // The example in the specification this wallet was built from: USDC on Base.
    let p = payment(&format!(
        "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address={EVM_ADDR}&uint256=1000000"
    ));
    assert_eq!(
        p.asset,
        Some(ExternalAsset::Usdc {
            chain: ChainId::Base
        })
    );
    assert_eq!(p.recipient, EVM_ADDR);
    assert_eq!(p.amount, Some(1_000_000));

    // Base's USDC contract named on Ethereum is not USDC there: refused, not paid as ether.
    assert!(
        unsupported(&format!(
            "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913/transfer?address={EVM_ADDR}&uint256=1"
        ))
        .contains("token")
    );
    assert!(unsupported(&format!("ethereum:{EVM_ADDR}@137")).contains("network"));
    assert!(unsupported(&format!("ethereum:{EVM_ADDR}@11155111")).contains("Sepolia"));
    assert!(
        unsupported(&format!(
            "ethereum:{EVM_ADDR}/approve?address={EVM_ADDR}&uint256=1"
        ))
        .contains("contract")
    );
    unsupported(&format!("ethereum:{EVM_ADDR}?value=1.5"));
    unsupported(&format!("ethereum:{EVM_ADDR}?value=1&value=2"));
    unsupported(
        "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?uint256=1000000",
    );
    let practice = classify(
        &format!("ethereum:{EVM_ADDR}@84532?value=1"),
        Network::Practice,
    );
    assert!(matches!(practice, Scanned::Payment(p) if p.chain == Some(ChainId::Base)));
}

#[cfg(feature = "evm")]
#[test]
fn exact_integers() {
    assert_eq!(parse_exact_integer("0"), Some(0));
    assert_eq!(parse_exact_integer("1e18"), Some(10u128.pow(18)));
    assert_eq!(
        parse_exact_integer("2.014e18"),
        Some(2_014_000_000_000_000_000)
    );
    assert_eq!(parse_exact_integer("1.50e1"), Some(15));
    assert_eq!(parse_exact_integer("1.5"), None);
    assert_eq!(parse_exact_integer("1.55e1"), None);
    assert_eq!(parse_exact_integer("-1"), None);
    assert_eq!(parse_exact_integer("1e-2"), None);
    assert_eq!(parse_exact_integer("1e40"), None);
    assert_eq!(parse_exact_integer(""), None);
    assert_eq!(parse_exact_integer("e5"), None);
}

#[cfg(feature = "solana")]
#[test]
fn solana_pay() {
    let p = payment(SOL_ADDR);
    assert_eq!((p.chain, p.asset), (Some(ChainId::Solana), None));

    let p = payment(&format!("solana:{SOL_ADDR}?amount=0.5"));
    assert_eq!(
        (p.asset, p.amount),
        (Some(ExternalAsset::Sol), Some(500_000_000))
    );

    let p = payment(&format!(
        "solana:{SOL_ADDR}?amount=12.5&spl-token={USDC_SOL}&reference={USDC_SOL}&reference={SOL_ADDR}&label=Caf%C3%A9&memo=Order%2042"
    ));
    assert_eq!(
        p.asset,
        Some(ExternalAsset::Usdc {
            chain: ChainId::Solana
        })
    );
    assert_eq!(p.amount, Some(12_500_000));
    assert_eq!(p.references.len(), 2);
    assert_eq!(p.label.as_deref(), Some("Café"));
    assert_eq!(p.memo.as_deref(), Some("Order 42"));

    // The token named after the amount still decides the amount's scale.
    let p = payment(&format!("solana:{SOL_ADDR}?spl-token={USDC_SOL}&amount=1"));
    assert_eq!(p.amount, Some(1_000_000));

    assert!(
        unsupported(&format!(
            "solana:{SOL_ADDR}?amount=1&spl-token=So11111111111111111111111111111111111111112"
        ))
        .contains("token")
    );
    // More decimal places than the token has.
    unsupported(&format!(
        "solana:{SOL_ADDR}?amount=0.0000001&spl-token={USDC_SOL}"
    ));
    unsupported(&format!("solana:{SOL_ADDR}?amount=1&amount=2"));
    unsupported("solana:https://example.com/pay");
    unsupported("solana:nope");
    // Devnet's USDC mint is not USDC on mainnet.
    unsupported(&format!(
        "solana:{SOL_ADDR}?amount=1&spl-token=4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
    ));

    // Base58 Solana addresses starting with `Xcr` / `xcr` / `XCR` must not be swallowed by Credits.
    for xcr_sol in [
        "Xcr1111111111111111111111111111111111111111",
        "xcr1111111111111111111111111111111111111111",
        "XCR1111111111111111111111111111111111111111",
    ] {
        let p = payment(xcr_sol);
        assert_eq!(
            (p.chain, p.recipient.as_str()),
            (Some(ChainId::Solana), xcr_sol)
        );
    }
}

#[cfg(feature = "xrpl")]
#[test]
fn xrp_addresses_and_tags() {
    let p = payment(XRP_ADDR);
    assert_eq!((p.chain, p.destination_tag), (Some(ChainId::Xrpl), None));
    assert_eq!(p.recipient, XRP_ADDR);

    // An X-address unpacks to the classic address and its tag.
    let p = payment("XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC");
    assert_eq!(
        (p.recipient.as_str(), p.destination_tag),
        (XRP_ADDR, Some(1))
    );

    let p = payment(&format!("xrpl:{XRP_ADDR}?dt=12345&amount=2.5"));
    assert_eq!(
        (p.destination_tag, p.amount),
        (Some(12345), Some(2_500_000))
    );
    let p = payment(&format!("ripple:{XRP_ADDR}?tag=7"));
    assert_eq!(p.destination_tag, Some(7));

    // Duplicate or aliased destination tags (`dt` + `tag` / case-variant) are refused.
    unsupported(&format!("xrpl:{XRP_ADDR}?dt=1&tag=2"));
    unsupported(&format!("xrpl:{XRP_ADDR}?dt=1&destination_tag=2"));
    unsupported(&format!("xrpl:{XRP_ADDR}?DT=1&dt=2"));

    // A test-network X-address on mainnet, a conflicting tag, a bad tag.
    assert!(unsupported("TVE26TYGhfLC7tQDno7G8dGtxSkYQn49b3qD26PK7FcGSKE").contains("network"));
    assert!(
        unsupported("xrpl:XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC?dt=2").contains("tag")
    );
    unsupported(&format!("xrpl:{XRP_ADDR}?dt=-1"));
    unsupported(&format!("xrpl:{XRP_ADDR}?dt=4294967296"));
    unsupported(&format!("xrpl:{XRP_ADDR}?amount=0.0000001"));
}
