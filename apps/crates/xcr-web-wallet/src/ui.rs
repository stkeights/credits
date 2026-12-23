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

//! Self-contained, zero-CDN HTML/CSS/JS Consumer Wallet (`Account & Vault` + 4-Dot Credchip),
//! CSRF-Protected Keystore Lock/Unlock, Natural Decimal `XCR` Inputs, Automatic Stealth Sweep,
//! Visual Contacts Book, Encrypted Activity Feed, Live QR Merchant POS, and Bearer Cash Vouchers.
//!
//! The markup, stylesheet, and script live in `web/` and are embedded at compile time and served
//! as separate `'self'` resources (`/`, `/wallet.css`, `/wallet.js`) under a strict
//! zero-`'unsafe-inline'` Content-Security-Policy with zero runtime file I/O.

/// Strict security headers for wallet-surface documents, scripts, stylesheets, and API responses:
/// zero `'unsafe-inline'` scripts or styles, zero framing, zero referrer leakage.
pub const WALLET_STRICT_HEADERS: &str = concat!(
    "Cache-Control: no-store\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "X-Frame-Options: DENY\r\n",
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; media-src 'self' mediastream: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n",
    "Referrer-Policy: no-referrer\r\n",
);

/// The wallet and POS HTML document shell (with `__XCR_CSRF_TOKEN__` placeholder in the
/// `<meta name="xcr-csrf">` tag and external `/wallet.css` & `/wallet.js` references).
pub const WALLET_AND_POS_HTML: &str = concat!(
    include_str!("../web/wallet_head.html"),
    include_str!("../web/wallet_body.html"),
    include_str!("../web/wallet_tail.html"),
);

/// Stylesheet served at `GET /wallet.css` on the loopback wallet listener.
pub const WALLET_CSS: &str = include_str!("../web/wallet.css");

/// Client script served at `GET /wallet.js` on the loopback wallet listener.
pub const WALLET_JS: &str = include_str!("../web/wallet.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_js_caps_raw_chips_and_raw_bits_length_and_u128_range() {
        assert!(WALLET_JS.contains("trimmedChips.length <= 29"));
        assert!(WALLET_JS.contains("chips * 10_000_000_000n <= MAX_U128"));
        assert!(WALLET_JS.contains("trimmedBits.length <= 39"));
    }

    #[test]
    fn wallet_html_and_csp_eliminate_unsafe_inline_and_inline_handlers() {
        assert!(!WALLET_STRICT_HEADERS.contains("unsafe-inline"));
        assert!(WALLET_STRICT_HEADERS.contains("script-src 'self'"));
        assert!(WALLET_STRICT_HEADERS.contains("style-src 'self'"));
        assert!(WALLET_AND_POS_HTML.contains(r#"<link rel="stylesheet" href="/wallet.css""#));
        assert!(WALLET_AND_POS_HTML.contains(r#"<script src="/wallet.js" defer></script>"#));
        assert!(
            WALLET_AND_POS_HTML.contains(r#"<meta name="xcr-csrf" content="__XCR_CSRF_TOKEN__""#)
        );
        assert!(!WALLET_AND_POS_HTML.contains("<style"));
        assert!(!WALLET_AND_POS_HTML.contains("<script>"));
        assert!(!WALLET_AND_POS_HTML.contains("onclick="));
        assert!(!WALLET_AND_POS_HTML.contains("onkeydown="));
        assert!(!WALLET_AND_POS_HTML.contains("style=\""));
        assert!(!WALLET_JS.contains("onclick="));
        assert!(!WALLET_JS.contains("style=\""));
    }
}
