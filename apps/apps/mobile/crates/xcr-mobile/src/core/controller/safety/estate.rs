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

//! The estate seal (`xcr_wallet::estate_seal`): the owner's inheritance kit split into `K`-of-`N`
//! cards for the people they trust, and the heirs' side, who bring `K` cards together and claim
//! through the owner's Legacy Split plan. The network itself begins a claim once the owner has
//! been inactive for the plan's period and makes the plan final once the grace period has
//! passed, at its epoch seals, paying out the owner's public balance then; until the plan is
//! final it tells nobody but the owner how it stands. The heirs' claim pays out what is left in
//! the owner's private funds, once the plan is final.
//!
//! Neither side keeps a card on disk. The owner's cards live in the snapshot only while the
//! screen that hands them over is open (`EstateCommand::Forget`); the heir's cards only until
//! the claim is done, the wallet locks or the screen is left.

use std::fmt;

use xcr_crypto::{domain_hash, os_random_32};
use xcr_primitives::Address;
use xcr_sdk::estate_seal::{EstateCard, EstateSealError, read_estate_cards};
use xcr_wallet::estate_seal::{
    EstateStage, claim_estate_seal, fetch_estate_stage, open_estate_seal,
    split_estate_seal_with_seed,
};

use super::EPOCHS_PER_DAY;
use crate::core::controller::{Worker, mutate, network_error, read};

/// What the estate screens ask for.
pub enum EstateCommand {
    /// Owner: seal the inheritance key into `total` cards, any `threshold` of which open it.
    Make {
        threshold: u8,
        total: u8,
        letter: String,
    },
    /// Heir: a card (or some of its parts) pasted or scanned.
    AddCards(String),
    /// Heir: asks the network where the estate stands.
    Stage,
    /// Heir: once the owner's plan is final, pays out what is left in their private funds.
    Claim,
    /// Forgets every card on both sides.
    Forget,
}

impl fmt::Debug for EstateCommand {
    // Cards and the letter are secret: they never reach a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Make {
                threshold, total, ..
            } => write!(f, "Make {{ {threshold} of {total} }}"),
            Self::AddCards(_) => f.write_str("AddCards(<redacted>)"),
            Self::Stage => f.write_str("Stage"),
            Self::Claim => f.write_str("Claim"),
            Self::Forget => f.write_str("Forget"),
        }
    }
}

impl EstateCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Make { .. } => Some("Sealing the cards…"),
            Self::Stage => Some("Asking the network…"),
            Self::Claim => Some("Claiming…"),
            _ => None,
        }
    }
}

/// One card the owner made, ready to hand over.
#[derive(Clone, PartialEq, Eq)]
pub struct MadeCard {
    pub index: u8,
    pub total: u8,
    pub threshold: u8,
    /// The estate id printed on every card of this split.
    pub estate_id: String,
    /// The printable card: what it is, then its parts.
    pub printable: String,
    /// The card as QR-sized parts, shown one at a time.
    pub parts: Vec<String>,
}

impl fmt::Debug for MadeCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MadeCard")
            .field("index", &self.index)
            .field("total", &self.total)
            .field("threshold", &self.threshold)
            .field("estate_id", &self.estate_id)
            .field("printable", &"<redacted>")
            .field("parts", &format_args!("[{} redacted]", self.parts.len()))
            .finish()
    }
}

impl Drop for MadeCard {
    fn drop(&mut self) {
        let mut p = std::mem::take(&mut self.printable).into_bytes();
        xcr_crypto::zeroize_vec(&mut p);
        for part in &mut self.parts {
            let mut bytes = std::mem::take(part).into_bytes();
            xcr_crypto::zeroize_vec(&mut bytes);
        }
    }
}

/// The estate the heir's cards open.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedEstate {
    pub owner: Address,
    /// The owner's letter to the heirs: their own words, shown as plain text.
    pub letter: String,
}

impl fmt::Debug for OpenedEstate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedEstate")
            .field("owner", &self.owner)
            .field("letter", &"<redacted>")
            .finish()
    }
}

impl Drop for OpenedEstate {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.letter).into_bytes();
        xcr_crypto::zeroize_vec(&mut bytes);
    }
}

/// The snapshot's view of the estate seal.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EstateView {
    /// Owner: the cards just made.
    pub made: Vec<MadeCard>,
    /// Heir: whole cards added so far, all of one estate.
    pub cards: Vec<EstateCard>,
    /// Heir: parts of a card printed in parts, while some are still missing.
    pub loose_parts: String,
    /// Heir: `(have, of)` parts of the card being put together.
    pub partial: Option<(usize, usize)>,
    /// Heir: once enough cards are in.
    pub opened: Option<OpenedEstate>,
    /// Heir: where the owner's plan stands, once asked.
    pub stage: Option<EstateStage>,
    /// Heir: what the last claim did, in plain words.
    pub claimed: Option<String>,
}

impl Drop for EstateView {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.loose_parts).into_bytes();
        xcr_crypto::zeroize_vec(&mut bytes);
    }
}

impl fmt::Debug for EstateView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstateView")
            .field("made", &self.made.len())
            .field("cards", &self.cards.len())
            .field("partial", &self.partial)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl EstateView {
    /// Heir: how many cards open this estate, once one is in.
    pub fn threshold(&self) -> Option<usize> {
        self.cards.first().map(|c| usize::from(c.threshold()))
    }

    /// Heir: how many more cards are needed.
    pub fn still_needed(&self) -> Option<usize> {
        self.threshold().map(|k| k.saturating_sub(self.cards.len()))
    }
}

/// An estate card error in plain words.
pub fn card_error(e: &EstateSealError) -> String {
    match e {
        EstateSealError::NotAnEstateCard | EstateSealError::NoCards => {
            String::from("That isn't an estate card. Estate cards start with xcrestate1_.")
        }
        EstateSealError::MalformedCard => {
            String::from("That estate card is incomplete or damaged.")
        }
        EstateSealError::ChecksumFailed => String::from(
            "That card was changed in copying: one of its letters is wrong. Copy it again.",
        ),
        EstateSealError::UnsupportedVersion(_) => {
            String::from("That card was made by a newer app. Update this app first.")
        }
        EstateSealError::IncompleteParts { have, count } => {
            format!("{have} of the card's {count} parts are in. Add the rest.")
        }
        EstateSealError::MixedEstates => {
            String::from("That card belongs to another estate than the cards already added.")
        }
        EstateSealError::DuplicateCard(i) => format!("Card {i} is already added."),
        EstateSealError::InsufficientCards { required, supplied } => {
            format!("{supplied} of the {required} cards needed are in.")
        }
        EstateSealError::IntegrityFailed => String::from(
            "These cards don't open the estate: at least one is not a genuine card of it.",
        ),
        other => other.to_string(),
    }
}

/// How long `epochs` of the network's one-minute epochs is, in seconds.
pub fn epochs_secs(epochs: u64) -> u64 {
    epochs.saturating_mul(86_400 / EPOCHS_PER_DAY)
}

impl Worker {
    pub(super) fn handle_estate(&self, cmd: EstateCommand) {
        match cmd {
            EstateCommand::Make {
                threshold,
                total,
                letter,
            } => self.make_estate_cards(threshold, total, &letter),
            EstateCommand::AddCards(text) => self.add_estate_cards(&text),
            EstateCommand::Stage => self.estate_stage(),
            EstateCommand::Claim => self.claim_estate(),
            EstateCommand::Forget => mutate(&self.state, |st| st.estate = EstateView::default()),
        }
    }

    fn make_estate_cards(&self, threshold: u8, total: u8, letter: &str) {
        let Some(seed) = self.seed() else { return };
        // The same fresh randomness the command-line wallet uses.
        let entropy = domain_hash("XCR.WALLET.ESTATE_SEAL.ENTROPY.V1", &[&os_random_32()]).0;
        match split_estate_seal_with_seed(&seed, threshold, total, letter, &entropy) {
            Ok(cards) => {
                let made = cards
                    .iter()
                    .map(|c| MadeCard {
                        index: c.index(),
                        total: c.total_cards(),
                        threshold: c.threshold(),
                        estate_id: c.estate_id_hex(),
                        printable: c.format_guardian_card(),
                        parts: c.to_qr_parts(),
                    })
                    .collect();
                mutate(&self.state, |st| st.estate.made = made);
                self.ok(format!(
                    "{total} estate cards made. Hand each one to its keeper; any {threshold} together open the estate."
                ));
            }
            Err(e) => self.fail(e.to_string()),
        }
    }

    fn add_estate_cards(&self, text: &str) {
        // Text with no card and no part of one adds nothing, whatever is already in: say so
        // and why, as for the first paste. (Read together with the cards already in, it would
        // otherwise read as fine and be reported as a card added.)
        let brings_something = text.split_whitespace().any(|w| {
            w.starts_with(xcr_sdk::estate_seal::ESTATE_CARD_PREFIX)
                || w.starts_with(xcr_sdk::multipart_qr::PART_PREFIX)
        });
        if !brings_something {
            return self.fail(card_error(&EstateSealError::NoCards));
        }
        let view = read(&self.state).estate.clone();
        let mut joined = view.loose_parts.clone();
        joined.push('\n');
        joined.push_str(text);
        // Cards already in are added again as text, so `read_estate_cards` sorts out parts
        // that complete a card and refuses a card given twice.
        let mut all: String = view.cards.iter().map(|c| c.to_text() + "\n").collect();
        all.push_str(&joined);
        let (cards, loose, partial) = match read_estate_cards(&all) {
            Ok(cards) => (cards, String::new(), None),
            Err(EstateSealError::IncompleteParts { have, count }) => {
                // The whole cards in what was given so far, without the loose parts.
                let whole: String = all
                    .split_whitespace()
                    .filter(|w| w.starts_with(xcr_sdk::estate_seal::ESTATE_CARD_PREFIX))
                    .collect::<Vec<_>>()
                    .join("\n");
                let parts: String = all
                    .split_whitespace()
                    .filter(|w| w.starts_with(xcr_sdk::multipart_qr::PART_PREFIX))
                    .collect::<Vec<_>>()
                    .join("\n");
                let cards = if whole.is_empty() {
                    Vec::new()
                } else {
                    match read_estate_cards(&whole) {
                        Ok(c) => c,
                        Err(e) => return self.fail(card_error(&e)),
                    }
                };
                (cards, parts, Some((have, count)))
            }
            Err(e) => return self.fail(card_error(&e)),
        };
        // Refuse a card that is repeated or from another estate now, not at the end.
        if let Some(first) = cards.first() {
            for (i, c) in cards.iter().enumerate() {
                if c.estate_id() != first.estate_id() {
                    return self.fail(card_error(&EstateSealError::MixedEstates));
                }
                if cards[..i].iter().any(|p| p.index() == c.index()) {
                    return self.fail(card_error(&EstateSealError::DuplicateCard(c.index())));
                }
            }
        }
        let k = cards.first().map_or(0, |c| usize::from(c.threshold()));
        let opened = if k > 0 && cards.len() >= k {
            match open_estate_seal(&cards) {
                Ok(o) => Some(OpenedEstate {
                    owner: o.owner,
                    letter: o.letter.clone(),
                }),
                Err(e) => return self.fail(e.to_string()),
            }
        } else {
            None
        };
        let have = cards.len();
        let ready = opened.is_some();
        mutate(&self.state, |st| {
            st.estate.cards = cards;
            st.estate.loose_parts = loose;
            st.estate.partial = partial;
            st.estate.opened = opened;
        });
        if ready {
            self.ok("The cards open the estate. Next, see where it stands.");
            self.estate_stage();
        } else if partial.is_none() && k > 0 {
            self.ok(format!("Card added: {have} of {k}. Add {} more.", k - have));
        }
    }

    fn estate_stage(&self) {
        let Some(owner) = read(&self.state).estate.opened.as_ref().map(|o| o.owner) else {
            return;
        };
        match fetch_estate_stage(&owner, self.endpoint()) {
            Ok(stage) => mutate(&self.state, |st| st.estate.stage = Some(stage)),
            Err(e) => self.fail(network_error(&e)),
        }
    }

    fn claim_estate(&self) {
        let cards = read(&self.state).estate.cards.clone();
        if cards.is_empty() {
            return;
        }
        match claim_estate_seal(&cards, self.endpoint()) {
            Ok(r) => {
                let swept = r.swept_total();
                let said = if !swept.is_zero() {
                    format!(
                        "{} was paid out from the estate's private funds to the people in the owner's plan.",
                        read(&self.state).show(swept)
                    )
                } else if matches!(r.stage_after, EstateStage::Finalized { .. }) {
                    String::from(
                        "The plan is final and the network has paid out its public balance. No private funds were left to pay out.",
                    )
                } else {
                    String::from(
                        "Nothing was paid out: the owner's plan isn't final yet. The network makes it final by itself; check again later.",
                    )
                };
                mutate(&self.state, |st| {
                    st.estate.stage = Some(r.stage_after);
                    st.estate.claimed = Some(said.clone());
                });
                self.ok(said);
            }
            Err(e) => self.fail(network_error(&e)),
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn estate_types_debug_redact_secrets() {
        let opened = OpenedEstate {
            owner: Address::from_bytes([0x55; 32]),
            letter: String::from("Confidential mobile heir letter text"),
        };
        let dbg_opened = format!("{opened:?}");
        assert!(dbg_opened.contains("<redacted>"), "{dbg_opened}");
        assert!(
            !dbg_opened.contains("Confidential mobile heir letter"),
            "{dbg_opened}"
        );

        let card = MadeCard {
            index: 1,
            total: 3,
            threshold: 2,
            estate_id: String::from("1234abcd"),
            printable: String::from("xcrestate1_secretmobilecard"),
            parts: vec![String::from("xcrqr1_secretmobilepart")],
        };
        let dbg_card = format!("{card:?}");
        assert!(dbg_card.contains("<redacted>"), "{dbg_card}");
        assert!(!dbg_card.contains("secretmobilecard"), "{dbg_card}");
        assert!(!dbg_card.contains("secretmobilepart"), "{dbg_card}");
    }
}
