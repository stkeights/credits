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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Text someone else wrote (a group's name, a member's name, a memo, a pledge's title), made
//! safe to put on screen.
//!
//! Such text arrives in a pasted or scanned code, or from the network. Before it is shown it
//! is brought to one line of plain characters: no control characters, no characters that
//! reorder or hide the text around them, no runs of blank space, and no more than a set
//! length. What is left reads the way it is stored, so a name can't pose as part of the app's
//! own sentence or push an amount off the screen.

/// Characters that take no space or change the direction of the text after them.
fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// `text` as one plain line of at most `max_chars` characters (longer text ends in "…").
pub fn shown(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut gap = false;
    for c in text.chars() {
        if hidden(c) || (c.is_control() && !c.is_whitespace()) {
            continue;
        }
        if c.is_whitespace() {
            gap = !out.is_empty();
            continue;
        }
        let needed = 1 + usize::from(gap);
        if count + needed > max_chars {
            out.push('…');
            return out;
        }
        if std::mem::take(&mut gap) {
            out.push(' ');
        }
        out.push(c);
        count += needed;
    }
    out
}

/// True when `text` has no control characters and nothing that hides or reorders text: what a
/// payment link's note must be to be read at all (`crate::pay_link`).
pub fn plain(text: &str) -> bool {
    !text.chars().any(|c| hidden(c) || c.is_control())
}

/// [`shown`], or `fallback` when nothing printable is left.
pub fn shown_or(text: &str, max_chars: usize, fallback: &str) -> String {
    let s = shown(text, max_chars);
    if s.is_empty() { fallback.to_owned() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_becomes_one_plain_line() {
        assert_eq!(shown("  Lisbon \n trip\t2027 ", 48), "Lisbon trip 2027");
        // A right-to-left override that would show "Bob paid 5" backwards is dropped.
        assert_eq!(shown("Bob\u{202e}5 diap", 48), "Bob5 diap");
        assert_eq!(shown("a\u{200b}b\u{feff}c\u{0}d\u{7f}e", 48), "abcde");
        assert_eq!(shown("\u{202e}\u{200f}\n", 48), "");
        assert_eq!(shown_or("\u{2066}\u{2069}", 48, "No name"), "No name");
    }

    #[test]
    fn long_text_is_cut_on_a_character() {
        assert_eq!(shown("abcdef", 3), "abc…");
        assert_eq!(shown("abc", 3), "abc");
        // "ééééé", written as escapes so the source stays plain (the glyph tests in lib.rs).
        assert_eq!(shown("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}", 2), "\u{e9}\u{e9}…");
        assert_eq!(shown("ab cd", 3), "ab…");
        assert_eq!(shown("anything", 0), "…");
    }
}
