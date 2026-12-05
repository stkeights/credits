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

//! One activity row's words and figure (`docs/DESIGN.md` §6, activity row), read from what the
//! app wrote when the event happened. Only the words move; nothing is made up.
//!
//! The figure on the right is always signed: money in has a +, money out a −. A swap signs its
//! XCR side ("Swapped XCR for 196 USDX", −100.00 XCR). A line that doesn't say which way its
//! amount went keeps the amount in its words instead of showing an unsigned figure that reads
//! as either. Desktop reads its feed the same way (`screens::event_line`).

use xcr_ui::{ActivityKind, Icon};

use crate::core::Activity;

/// Dots in place of a number while balances are hidden.
const HIDDEN: &str = "••••";

/// An activity line as a direction, words and a signed amount: "Sent 3 XCR to @maya" becomes
/// (Sent, "Sent to @maya", "−3 XCR").
pub(super) fn describe(a: &Activity, hide: bool) -> (ActivityKind, String, String) {
    let t = a.text.as_str();
    let kind = if !a.ok {
        ActivityKind::Failed
    } else if t.starts_with("Received") {
        ActivityKind::Received
    } else if t.starts_with("Sent") {
        ActivityKind::Sent
    } else if t.starts_with("Swap") {
        ActivityKind::Swapped
    } else {
        ActivityKind::Other(Icon::Activity)
    };
    let tokens: Vec<&str> = t.split_whitespace().collect();
    let keep = |kind| (kind, words_of(&tokens, hide), String::new());
    if !a.ok {
        return keep(kind);
    }
    if matches!(kind, ActivityKind::Swapped) {
        // A swap moves XCR one way and a token the other. The XCR side is the signed figure
        // (paid out when it comes before "for", got when it comes after); the words keep the
        // token side.
        let Some(i) = figures(&tokens).find(|&i| unit(tokens[i + 1]) == "XCR") else {
            return keep(kind);
        };
        let paid = tokens
            .iter()
            .position(|w| *w == "for")
            .is_some_and(|f| i < f);
        let amount = figure(if paid { '−' } else { '+' }, tokens[i], "XCR", hide);
        let mut rest = tokens.clone();
        rest.remove(i);
        return (kind, words_of(&rest, hide), amount);
    }
    let Some(i) = figures(&tokens).next() else {
        return keep(kind);
    };
    let sign = match (tokens[i].chars().next(), &kind) {
        (Some(c @ ('+' | '-' | '−')), _) => Some(if c == '+' { '+' } else { '−' }),
        (_, ActivityKind::Received) => Some('+'),
        (_, ActivityKind::Sent) => Some('−'),
        _ => None,
    };
    // Lift the amount out of the words only where the sentence still reads without it: right
    // after the first word ("Sent 5.00 XCR to …") or at the end of a sentence.
    let last_of_sentence = tokens[i + 1].ends_with(['.', ',', ':']) || i + 2 == tokens.len();
    let (Some(sign), true) = (sign, i == 1 || last_of_sentence) else {
        return keep(kind);
    };
    let amount = figure(sign, tokens[i], unit(tokens[i + 1]), hide);
    let mut before: Vec<String> = tokens[..i].iter().map(|w| (*w).to_owned()).collect();
    if before.last().is_some_and(|w| w == "of") {
        before.pop();
    }
    // "Sent 3.00 XCR. You can cancel it…" keeps its full stop: "Sent. You can cancel it…".
    let stop = &tokens[i + 1][unit(tokens[i + 1]).len()..];
    if let Some(w) = before.last_mut().filter(|_| i + 2 < tokens.len()) {
        w.push_str(stop);
    }
    let mut words = before.join(" ");
    if i + 2 < tokens.len() {
        words.push(' ');
        words.push_str(&words_of(&tokens[i + 2..], hide));
    }
    if words == "Received a private payment" {
        words = String::from("Received privately");
    }
    (kind, words, amount)
}

/// Where each figure ("12.5 XCR", "+1,040.40 XCR", "200 SUN": a number then an upper-case
/// unit) starts, as token indexes.
fn figures<'a>(tokens: &'a [&str]) -> impl Iterator<Item = usize> + 'a {
    (0..tokens.len().saturating_sub(1)).filter(|&i| is_number(tokens[i]) && is_unit(tokens[i + 1]))
}

fn is_number(w: &str) -> bool {
    let n = w.trim_start_matches(['+', '-', '−']).replace(',', "");
    !n.is_empty() && n.parse::<f64>().is_ok()
}

fn is_unit(w: &str) -> bool {
    let u = unit(w);
    !u.is_empty() && u.chars().all(|c| c.is_ascii_uppercase())
}

/// "XCR." is the unit "XCR" at the end of a sentence.
fn unit(w: &str) -> &str {
    w.trim_end_matches(['.', ',', ':'])
}

/// The figure on the right, signed, or dots while balances are hidden.
fn figure(sign: char, number: &str, unit: &str, hide: bool) -> String {
    if hide {
        format!("{HIDDEN} {unit}")
    } else {
        let digits = number.trim_start_matches(['+', '-', '−']);
        format!("{sign}{digits} {unit}")
    }
}

/// The words as they are, with every figure in them turned to dots while balances are hidden.
fn words_of(tokens: &[&str], hide: bool) -> String {
    let mut out: Vec<&str> = tokens.to_vec();
    if hide {
        let at: Vec<usize> = figures(tokens).collect();
        for i in at {
            out[i] = HIDDEN;
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(text: &str, hide: bool) -> (ActivityKind, String, String) {
        let a = Activity {
            text: text.into(),
            ok: true,
            at_unix: 0,
        };
        describe(&a, hide)
    }

    #[test]
    fn amounts_come_out_of_activity_words() {
        let (k, w, amt) = row("Sent 3 XCR to @maya", false);
        assert!(matches!(k, ActivityKind::Sent));
        assert_eq!((w.as_str(), amt.as_str()), ("Sent to @maya", "−3 XCR"));
        let (_, w, amt) = row("Received a private payment of 12.5 XCR", false);
        assert_eq!(
            (w.as_str(), amt.as_str()),
            ("Received privately", "+12.5 XCR")
        );
        let (_, w, amt) = row("Received +100 XCR", false);
        assert_eq!((w.as_str(), amt.as_str()), ("Received", "+100 XCR"));
        let (_, _, amt) = row("Received +100 XCR", true);
        assert_eq!(amt, "•••• XCR");
        let (_, w, amt) = row(
            "Sent 3.00 XCR. You can cancel it for 10 min: Undo here.",
            false,
        );
        assert_eq!(amt, "−3.00 XCR");
        assert_eq!(w, "Sent. You can cancel it for 10 min: Undo here.");
    }

    /// DESIGN.md §6: "Swapped XCR for 196 USDX", −100.00 XCR.
    #[test]
    fn a_swap_signs_its_xcr_side_and_keeps_the_token_in_its_words() {
        let (k, w, amt) = row("Swapped 100.00 XCR for 196 USDX", false);
        assert!(matches!(k, ActivityKind::Swapped));
        assert_eq!(
            (w.as_str(), amt.as_str()),
            ("Swapped XCR for 196 USDX", "−100.00 XCR")
        );
        let (_, w, amt) = row("Swapped 10,400 USDX for 5,200.00 XCR", false);
        assert_eq!(
            (w.as_str(), amt.as_str()),
            ("Swapped 10,400 USDX for XCR", "+5,200.00 XCR")
        );
        // The controller's own words for a swap (`trade_words::swap_done`) read the same way.
        let (_, w, amt) = row("Swap done: XCR for USDX.", false);
        assert_eq!((w.as_str(), amt.as_str()), ("Swap done: XCR for USDX.", ""));
        let (_, w, amt) = row("Swapped 100.00 XCR for 196 USDX", true);
        assert_eq!(
            (w.as_str(), amt.as_str()),
            ("Swapped XCR for •••• USDX", "•••• XCR")
        );
    }

    /// An order, a pool deposit or a vault move says an amount without saying it left or
    /// arrived: it stays in the words, and no unsigned figure is shown.
    #[test]
    fn an_amount_without_a_direction_stays_in_the_words() {
        for text in [
            "Order placed: buy 50 USDX at 2.00 XCR each. It waits on the book until it fills or \
             you cancel it.",
            "Put 10.00 XCR and 5 USDX into the USDX pool.",
            "Moved 25.00 XCR into the Safety Vault",
            "Cashed 4.00 XCR. It's in your wallet now.",
        ] {
            let (_, w, amt) = row(text, false);
            assert!(amt.is_empty(), "{text}: {amt}");
            assert_eq!(w, text);
            let (_, w, amt) = row(text, true);
            assert!(amt.is_empty(), "{text}: {amt}");
            assert!(!w.chars().any(|c| c.is_ascii_digit()), "{w}");
        }
    }

    #[test]
    fn a_failed_line_keeps_its_words() {
        let a = Activity {
            text: "Couldn't send to address:9f2c41aa0b7e: isn't a registered address.".into(),
            ok: false,
            at_unix: 0,
        };
        let (k, w, amt) = describe(&a, false);
        assert!(matches!(k, ActivityKind::Failed));
        assert_eq!(w, a.text);
        assert!(amt.is_empty());
    }
}
