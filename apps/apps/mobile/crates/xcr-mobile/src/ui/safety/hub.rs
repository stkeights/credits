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

//! The safeguards on the Security screen, grouped by what a person is trying to do, each one
//! tap from there (`docs/DESIGN.md` §7: every feature within three taps of a tab).
//!
//! Ten safeguards in one row of chips asked people to scan and compare them all (Hick's law:
//! choice time grows with the number of options) and named some by how they are built
//! ("Shamir"). Here they are three short groups with a plain title and one line each on when
//! to use it (recognition over recall, Nielsen 6), so the choice is first "what for", then
//! "which". Every row is always shown, in every wallet: what is listed never depends on what is
//! set up, so the list reads the same in any session (`controller/safety/sos.rs`).

use egui::Ui;
use xcr_ui::{Card, Icon, Tone};

use super::Section;
use crate::ui::Go;
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Leading};

/// One row: the safeguard, its icon and one line on when to use it.
type Row = (Section, Icon, &'static str);

/// The groups, in the order a person is likely to need them: everyday payments first, then
/// savings and what happens after them, then the rare emergency.
pub(in crate::ui) const GROUPS: [(&str, &[Row]); 3] = [
    (
        "Everyday payments",
        &[
            (
                Section::Shield,
                Icon::Security,
                "Holds big payments to new people; a co-pilot you trust can stop a scam",
            ),
            (
                Section::Contacts,
                Icon::Contacts,
                "People you pay, with words to check it's really them",
            ),
            (
                Section::Envelopes,
                Icon::Coins,
                "Monthly budgets for what you send",
            ),
            (
                Section::Alerts,
                Icon::Notifications,
                "What this wallet noticed and told you about",
            ),
        ],
    ),
    (
        "Savings and inheritance",
        &[
            (
                Section::Vault,
                Icon::Vault,
                "Savings that take 24 hours to leave, so a theft can be stopped",
            ),
            (
                Section::Shamir,
                Icon::Phrase,
                "Split your recovery phrase between people you trust",
            ),
            (
                Section::Legacy,
                Icon::Family,
                "Who receives your money if the wallet goes quiet for a long time",
            ),
            (
                Section::Estate,
                Icon::Deed,
                "Cards your heirs bring together to claim",
            ),
        ],
    ),
    (
        "If someone forces you",
        &[
            (
                Section::Duress,
                Icon::Lock,
                "A second PIN that opens a different, smaller wallet",
            ),
            (
                Section::Sos,
                Icon::Support,
                "Quietly tells people you trust if that PIN is used to move money",
            ),
        ],
    ),
];

impl Section {
    /// The screen title, and the row on Security that opens it. Plain words, no protocol
    /// names on the main path (`docs/DESIGN.md` §1.5).
    pub fn title(self) -> &'static str {
        match self {
            Section::Shield => "Scam shield and co-pilot",
            Section::Contacts => "Contacts and check words",
            Section::Envelopes => "Budgets",
            Section::Alerts => "Alerts",
            Section::Vault => "Safety Vault",
            Section::Shamir => "Backup shares",
            Section::Legacy => "Legacy plan",
            Section::Estate => "Estate cards",
            Section::Duress => "Duress PIN",
            Section::Sos => "Silent SOS",
        }
    }
}

/// The safeguards, grouped, on the Security screen. A tap opens one.
pub fn hub(ui: &mut Ui, pal: &Palette, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    for (title, rows) in GROUPS {
        let _ = Card::new().title(title).show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for &(section, icon, sub) in rows {
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(icon, Tone::Info),
                    section.title(),
                    sub,
                    "›",
                    None,
                )
                .clicked()
                {
                    *nav = Some(Go::Safeguards(section));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_safeguard_is_in_one_short_group() {
        let all = [
            Section::Alerts,
            Section::Contacts,
            Section::Envelopes,
            Section::Duress,
            Section::Vault,
            Section::Legacy,
            Section::Shamir,
            Section::Shield,
            Section::Estate,
            Section::Sos,
        ];
        for s in all {
            let n = GROUPS
                .iter()
                .flat_map(|(_, rows)| rows.iter())
                .filter(|(r, ..)| *r == s)
                .count();
            assert_eq!(n, 1, "{s:?} is listed {n} times");
            assert!(
                !s.title().contains("Shamir"),
                "a protocol name on the main path"
            );
        }
        // Few choices at each level (DESIGN.md §1.6).
        assert!(GROUPS.iter().all(|(_, rows)| (2..=4).contains(&rows.len())));
    }
}
