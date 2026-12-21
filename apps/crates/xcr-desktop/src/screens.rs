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

//! The sidebar's destinations (`docs/DESIGN.md` §7 and §9), one module each, plus first-run
//! setup and unlock. Screens draw with `xcr_ui` components and [`crate::kit`]; anything that
//! signs goes through [`crate::review`].

pub mod activity;
pub mod advanced;
pub mod checkup;
pub mod external;
/// How Other assets writes an amount, until the pinned xcr-multichain does it itself.
mod external_amounts;
pub mod grow;
pub mod home;
pub mod mining;
pub mod needs_you;
pub mod node;
pub mod onboarding;
pub mod ownership;
pub mod password;
pub mod pay;
pub mod phrase_check;
pub mod plate;
pub mod recover;
pub mod security;
pub mod settings;
pub mod tax;
pub mod together;
pub mod trade;

use xcr_primitives::Amount;
use xcr_ui::{ActivityKind, Icon, StatusChip};

use crate::backend::UiSnapshot;

/// An amount as a number and its unit, for stat tiles ("1,284.52", "XCR"), or dots while
/// balances are hidden.
pub fn number_and_unit(snap: &UiSnapshot, a: Amount) -> (String, &'static str) {
    let (n, unit, _) = compact_number_and_unit(snap, a);
    (n, unit)
}

/// Compact human-readable KPI amount formatting (2 decimals for ≥ 1 XCR, up to 4 significant
/// decimals for small non-zero amounts) plus an optional full-precision tooltip string so
/// narrow KPI `StatTile`s never clip trailing dust while preserving exact precision on hover.
pub fn compact_number_and_unit(
    snap: &UiSnapshot,
    a: Amount,
) -> (String, &'static str, Option<String>) {
    if snap.hide_figures {
        return (String::from("••••"), "XCR", None);
    }
    let full_display = a.format_display();
    let (whole, frac_with_dot) = a.display_parts();
    let frac = frac_with_dot.strip_prefix('.').unwrap_or("");
    let compact = if a.is_zero() {
        String::from("0.00")
    } else if whole != "0" {
        // ≥ 1 XCR: show clean 2 decimals (e.g. "1,584.52").
        let two = &frac[..2.min(frac.len())];
        if two.len() == 2 {
            format!("{whole}.{two}")
        } else {
            format!("{whole}.{two:0<2}")
        }
    } else {
        // < 1 XCR: show up to 4 significant decimals (at least 2).
        let trimmed = frac.trim_end_matches('0');
        let take = trimmed.len().clamp(2, 4).min(frac.len());
        let slice = &frac[..take];
        if slice.chars().all(|c| c == '0') {
            String::from("<0.0001")
        } else {
            format!("{whole}.{slice}")
        }
    };
    let tooltip = Some(format!("Exact balance: {full_display}"));
    (compact, "XCR", tooltip)
}

/// One line of the activity feed, read from the backend's words: what kind of event, what it
/// says, the signed amount if it names one, and a chip when it isn't final.
pub struct EventLine {
    pub kind: ActivityKind,
    pub words: String,
    pub amount: String,
    /// What kind of event, in a word or two: the row's second line.
    pub what: &'static str,
    pub chip: Option<StatusChip>,
}

/// Reads an activity message ("Sent 5.00 XCR to @maya", "Received or earned +0.40 XCR") into an
/// [`EventLine`]. Only the words change; nothing is made up.
///
/// The figure on the right is always signed (`docs/DESIGN.md` §6, activity row): money in has
/// a +, money out a −. A message that doesn't say which way its amount went keeps the amount
/// in its words instead of showing an unsigned figure that reads as either.
pub fn event_line(raw: &str, hide: bool) -> EventLine {
    let text = crate::kit::clean(&crate::backend::mask_figures_in_line(raw, hide));
    let lower = text.to_lowercase();
    let kind = if lower.contains("fail") || lower.contains("error") || lower.contains("couldn") {
        ActivityKind::Failed
    } else if lower.contains("swap") || lower.contains("traded") || lower.contains("order") {
        ActivityKind::Swapped
    } else if lower.contains("back from the safety vault") {
        // Your own money coming home: in, but neither earned nor paid by anyone.
        ActivityKind::Received
    } else if lower.contains("held") || lower.contains("vault") {
        ActivityKind::Held
    } else if lower.contains("earned") || lower.contains("received") || lower.contains("claimed") {
        ActivityKind::Received
    } else if lower.contains("sent") || lower.contains("paid") || lower.contains("burn") {
        ActivityKind::Sent
    } else {
        ActivityKind::Other(Icon::Info)
    };
    // The first XCR amount in the message, with its sign if it has one, and where it sits.
    let mut amount = String::new();
    let mut words = text.clone();
    if let Some(i) = text.find(" XCR") {
        let head = &text[..i];
        let start = head
            .rfind(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | ',' | '+' | '-' | '•')))
            .map_or(0, |j| {
                j + head[j..].chars().next().map_or(1, char::len_utf8)
            });
        let figure = &text[start..i];
        let is_figure = figure.chars().any(|c| c.is_ascii_digit() || c == '•');
        let before = text[..start].trim_end();
        let after = text[i + 4..].trim_start();
        if is_figure && matches!(kind, ActivityKind::Swapped) && lower.starts_with("swapped ") {
            // A swap moves XCR one way and a token the other. The XCR side is the signed
            // figure (paid out when it comes before "for", got when it comes after), and the
            // words keep the token side: "Swapped XCR for 196 USDX", −100.00 XCR.
            let paid = text.find(" for ").is_some_and(|f| start < f);
            let digits = figure.trim_start_matches(['+', '-']);
            amount = format!("{}{digits} XCR", if paid { '\u{2212}' } else { '+' });
            words = format!("{before} XCR {after}").trim().to_owned();
        } else if is_figure {
            // Lift the amount out of the words only where the sentence still reads without
            // it: right after the first word ("Sent 5.00 XCR to …") or at the end.
            let liftable =
                !before.contains(' ') || after.is_empty() || after.starts_with(['(', '.', ',']);
            let signed = match kind {
                _ if figure.starts_with(['+', '-']) => {
                    format!("{figure} XCR").replacen('-', "\u{2212}", 1)
                }
                ActivityKind::Received => format!("+{figure} XCR"),
                ActivityKind::Sent => format!("\u{2212}{figure} XCR"),
                // No direction: the amount stays in the words.
                _ => String::new(),
            };
            if liftable && !signed.is_empty() {
                amount = signed;
                words = format!("{}{}", &text[..start], &text[i + 4..])
                    .replace("  ", " ")
                    .trim()
                    .trim_end_matches([':', ',', '.'])
                    .trim()
                    .to_owned();
            }
        }
    }
    let chip = (lower.contains("pending") || lower.contains("queued")).then(StatusChip::pending);
    if words.is_empty() {
        words = text;
    }
    let what = match kind {
        ActivityKind::Failed => "Didn't go through",
        ActivityKind::Swapped => "Trade",
        ActivityKind::Held if lower.contains("vault") => "Safety Vault",
        ActivityKind::Held => "Held payment",
        ActivityKind::Received if lower.contains("safety vault") => "Safety Vault",
        // A rise in the balance this wallet didn't start: a payment or a reward, one word
        // for both.
        ActivityKind::Received if lower.contains("received or earned") => "Money in",
        ActivityKind::Received if lower.contains("earned") => "Earnings",
        ActivityKind::Received => "Payment in",
        ActivityKind::Sent => "Payment out",
        _ => "Update",
    };
    EventLine {
        kind,
        words,
        amount,
        what,
        chip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rise_in_the_balance_reads_as_money_in_with_a_signed_amount() {
        let e = event_line("Received or earned +1,040.40 XCR", false);
        assert!(matches!(e.kind, ActivityKind::Received));
        assert_eq!(e.amount, "+1,040.40 XCR");
        assert_eq!(e.words, "Received or earned");
        assert_eq!(e.what, "Money in");
    }

    #[test]
    fn a_swap_signs_its_xcr_side_and_keeps_the_token_in_its_words() {
        let e = event_line("Swapped 100.00 XCR for 196 USDX", false);
        assert!(matches!(e.kind, ActivityKind::Swapped));
        assert_eq!(e.amount, "\u{2212}100.00 XCR");
        assert_eq!(e.words, "Swapped XCR for 196 USDX");
        let e = event_line("Swapped 10,400 USDX for 5,200.00 XCR", false);
        assert_eq!(e.amount, "+5,200.00 XCR");
        assert_eq!(e.words, "Swapped 10,400 USDX for XCR");
        let h = event_line("Swapped 100.00 XCR for 196 USDX", true);
        assert!(h.amount.starts_with('\u{2212}'), "{}", h.amount);
        assert!(!h.amount.contains('1'), "{}", h.amount);
    }

    #[test]
    fn an_amount_without_a_direction_stays_in_the_words() {
        let e = event_line("Order placed: buy 50 USDX at 2.00 XCR each.", false);
        assert!(e.amount.is_empty(), "{}", e.amount);
        assert!(e.words.contains("2.00 XCR"), "{}", e.words);
        let e = event_line("Put 10.00 XCR and 5 USDX into the USDX pool.", false);
        assert!(e.amount.is_empty(), "{}", e.amount);
        assert!(e.words.starts_with("Put 10.00 XCR"), "{}", e.words);
    }

    #[test]
    fn money_back_from_the_safety_vault_says_so() {
        let e = event_line("Came back from the Safety Vault +25.00 XCR", false);
        assert!(matches!(e.kind, ActivityKind::Received));
        assert_eq!(e.amount, "+25.00 XCR");
        assert_eq!(e.words, "Came back from the Safety Vault");
        assert_eq!(e.what, "Safety Vault");
    }

    #[test]
    fn a_send_is_negative_and_hidden_figures_stay_hidden() {
        let e = event_line("Sent 5.00 XCR to @maya", false);
        assert!(matches!(e.kind, ActivityKind::Sent));
        assert_eq!(e.amount, "\u{2212}5.00 XCR");
        let h = event_line("Sent 5.00 XCR to @maya", true);
        assert!(!h.amount.contains('5'), "{}", h.amount);
    }

    #[test]
    fn a_message_without_an_amount_keeps_its_words() {
        let e = event_line("Wallet unlocked", false);
        assert_eq!(e.words, "Wallet unlocked");
        assert!(e.amount.is_empty());
    }
}
