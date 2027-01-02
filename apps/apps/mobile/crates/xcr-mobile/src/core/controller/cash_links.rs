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

//! Cash links: money sent as a link in a chat, with a PIN told another way.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is `xcr_wallet::cash_links`; the list of links this wallet made is a
//! `CommunityBook` of its own beside the wallet, which holds no link secret and no PIN.

use std::fmt;
use std::path::PathBuf;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{
    CASH_LINK_DEFAULT_HOST, CASH_LINK_DEFAULT_KDF_ROUNDS, CashLinkError, format_utc_minute,
};
use xcr_wallet::cash_links::{
    CashLinkClaimError, CashLinkState, CashLinkTerms, cash_link_claim_with_seed,
    cash_link_create_with_seed, cash_link_state, cash_link_take_back_with_seed, read_cash_link,
};
use xcr_wallet::community::{CommunityBook, HeldPaymentView, held_payment_status};

use super::{Worker, fee, mutate, network_error, now_secs, read};
use crate::core::net::Network;

/// Longest a cash link may stay claimable, in days.
pub const MAX_DAYS: u32 = 90;
/// Digits in a PIN the app makes.
pub const PIN_DIGITS: usize = 6;
/// How many of the wallet's links the screen lists, newest first.
const LISTED: usize = 30;

/// The PIN a new link is protected with.
#[derive(Clone, PartialEq, Eq)]
pub enum PinChoice {
    /// The app makes a random PIN of [`PIN_DIGITS`] digits.
    Made,
    /// The sender's own PIN or passphrase.
    Own(String),
    /// No PIN: whoever has the link has the money.
    NoPin,
}

impl fmt::Debug for PinChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Made => "Made",
            Self::Own(_) => "Own(..)",
            Self::NoPin => "NoPin",
        })
    }
}

/// What the Cash links screen asks for. Amounts are parsed by the UI.
pub enum CashLinkCommand {
    Refresh,
    /// Makes and funds a link worth `amount` to whoever claims it.
    Create {
        amount: Amount,
        pin: PinChoice,
        days: u32,
    },
    /// The new link and its PIN were passed on: forget them.
    DismissNew,
    /// Asks the network whether a received link still holds its money.
    Look(String),
    /// Claims a received link into this wallet. `pin` is empty for a link without one.
    Claim {
        link: String,
        pin: String,
    },
    DismissClaimed,
    /// Takes back one of this wallet's links that expired unclaimed.
    TakeBack(Hash32),
}

impl fmt::Debug for CashLinkCommand {
    /// Cash link URLs (bearer secrets) and PINs are redacted so they never reach logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refresh => f.write_str("Refresh"),
            Self::Create { amount, pin, days } => f
                .debug_struct("Create")
                .field("amount", amount)
                .field("pin", pin)
                .field("days", days)
                .finish(),
            Self::DismissNew => f.write_str("DismissNew"),
            Self::Look(_) => f.write_str("Look(<redacted>)"),
            Self::Claim { .. } => f.write_str("Claim { link: <redacted>, pin: <redacted> }"),
            Self::DismissClaimed => f.write_str("DismissClaimed"),
            Self::TakeBack(id) => f.debug_tuple("TakeBack").field(id).finish(),
        }
    }
}

impl CashLinkCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::DismissNew | Self::DismissClaimed | Self::Look(_) => None,
            Self::Create { .. } => Some("Making the link…"),
            Self::Claim { .. } => Some("Claiming…"),
            Self::TakeBack(_) => Some("Taking it back…"),
        }
    }
}

/// A link just made, with its PIN. Kept only until the sender says it was passed on, and
/// never written to disk.
#[derive(Clone, PartialEq, Eq)]
pub struct NewCashLink {
    pub claim_id: Hash32,
    /// `https://…/claim#k=…`, for a chat.
    pub url: String,
    /// `xcrcash1_…`, for the QR code and for places that are not links.
    pub text: String,
    /// The PIN to tell them another way, if the link has one.
    pub pin: Option<String>,
    /// What the person who claims it receives.
    pub gift: Amount,
    /// What left this wallet.
    pub total_cost: Amount,
    pub expiry_unix: u64,
}

impl fmt::Debug for NewCashLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The link and the PIN are the money: neither belongs in a log.
        f.debug_struct("NewCashLink")
            .field("claim_id", &self.claim_id)
            .field("gift", &self.gift)
            .finish_non_exhaustive()
    }
}

/// Everything the Cash links screen shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CashLinksView {
    pub loaded: bool,
    /// The wallet and network everything here belongs to.
    pub owner: Option<(Address, Network)>,
    /// Links this wallet made, newest first.
    pub mine: Vec<HeldPaymentView>,
    pub latest: Option<NewCashLink>,
    /// The received link last looked up, by its payment's id, and what the network said.
    pub looked: Option<(Hash32, CashLinkState)>,
    /// The received link last claimed, by its payment's id, and what arrived.
    pub claimed: Option<(Hash32, Amount)>,
}

/// A random PIN of [`PIN_DIGITS`] digits, every value equally likely.
pub fn new_pin() -> String {
    const SPAN: u32 = 1_000_000;
    // The largest multiple of SPAN a u32 holds: draws at or above it are thrown away, so the
    // remainder is not skewed towards low PINs.
    const LIMIT: u32 = u32::MAX - u32::MAX % SPAN;
    loop {
        let r = xcr_crypto::os_random_32();
        for c in r.as_chunks::<4>().0 {
            let n = u32::from_le_bytes(*c);
            if n < LIMIT {
                return format!("{:0width$}", n % SPAN, width = PIN_DIGITS);
            }
        }
    }
}

/// A node's or the wallet's reason as a sentence: it starts with a capital.
/// Why a cash link can't be claimed, in this app's words. A link from an older version of Credits
/// (its PIN protection is retired) is said plainly, with what happens to its money; everything
/// else is core's own sentence.
pub fn link_problem(e: &CashLinkClaimError) -> String {
    match e {
        CashLinkClaimError::Link(CashLinkError::RetiredVersion(_)) => String::from(
            "This cash link was made by an older version of Credits and can't be claimed any more. Ask the sender for a new link. If nobody claims it, its money goes back to the sender when it expires.",
        ),
        other => other.to_string(),
    }
}

fn sentence(why: &str) -> String {
    let mut c = why.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

impl Worker {
    fn cash_link_book(&self) -> PathBuf {
        let st = read(&self.state);
        self.paths.data().join(format!(
            "cashlinks-{}-{}.dat",
            st.address.short_hex(),
            st.network.tag()
        ))
    }

    fn refresh_cash_links(&self, seed: &[u8; 32]) {
        let me = read(&self.state).address;
        let ep = self.endpoint();
        let mut mine: Vec<HeldPaymentView> = CommunityBook::load(&self.cash_link_book(), seed)
            .held
            .into_iter()
            .rev()
            .take(LISTED)
            .map(|record| HeldPaymentView {
                status: held_payment_status(&record, &me, ep),
                record,
            })
            .collect();
        mine.dedup_by_key(|v| v.record.claim_id);
        mutate(&self.state, |s| {
            // Another wallet or network: nothing shown before belongs to this one.
            let here = Some((s.address, s.network));
            if s.cash_links.owner != here {
                s.cash_links = CashLinksView {
                    owner: here,
                    ..CashLinksView::default()
                };
            }
            s.cash_links.mine = mine;
            s.cash_links.loaded = true;
        });
    }

    pub(super) fn handle_cash_links(&self, cmd: CashLinkCommand) {
        match cmd {
            CashLinkCommand::DismissNew => {
                return mutate(&self.state, |s| s.cash_links.latest = None);
            }
            CashLinkCommand::DismissClaimed => {
                return mutate(&self.state, |s| s.cash_links.claimed = None);
            }
            CashLinkCommand::Look(text) => return self.look_at_cash_link(&text),
            CashLinkCommand::Refresh => {
                // A background refresh stays quiet while the wallet is locked.
                let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
                if let Some(seed) = seed {
                    self.refresh_cash_links(&seed);
                }
                return;
            }
            _ => {}
        }
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let shown = |a: Amount| read(&self.state).show(a);
        match cmd {
            CashLinkCommand::Create { amount, pin, days } => {
                if !(1..=MAX_DAYS).contains(&days) {
                    return self.fail(format!("Pick between 1 and {MAX_DAYS} days."));
                }
                let expiry_unix = now_secs().saturating_add(u64::from(days) * 86_400);
                // The gift, the fee they pay to move it into their wallet, and this payment's.
                let need = amount.saturating_add(fee()).saturating_add(fee());
                if !self.spendable_check(need) {
                    return;
                }
                let pin = match pin {
                    PinChoice::Made => Some(new_pin()),
                    PinChoice::Own(p) => Some(p.trim().to_owned()),
                    PinChoice::NoPin => None,
                };
                let terms = CashLinkTerms {
                    pin: pin.as_deref(),
                    expiry_unix,
                    host: CASH_LINK_DEFAULT_HOST,
                    kdf_rounds: CASH_LINK_DEFAULT_KDF_ROUNDS,
                };
                match cash_link_create_with_seed(&seed, amount, terms, ep) {
                    Ok(mut made) => {
                        CommunityBook::remember_held(&self.cash_link_book(), &seed, &made.record);
                        self.books.current(&self.paths.data(), &self.state, |b| {
                            b.record(
                                &seed,
                                "voucher_out",
                                made.total_cost,
                                made.record.claim_id.to_hex(),
                                "Cash link",
                            );
                        });
                        // What to do now, until when, and what happens if nobody claims it.
                        let how = if pin.is_some() {
                            "Send the link, and tell them the PIN another way."
                        } else {
                            "Anyone who has it can claim it."
                        };
                        let said = format!(
                            "Cash link ready. {how} It can be claimed until {}; if nobody does, it comes back to you by itself.",
                            format_utc_minute(expiry_unix)
                        );
                        mutate(&self.state, |s| {
                            s.cash_links.latest = Some(NewCashLink {
                                claim_id: made.record.claim_id,
                                url: std::mem::take(&mut made.url),
                                text: std::mem::take(&mut made.text),
                                pin,
                                gift: made.gift,
                                total_cost: made.total_cost,
                                expiry_unix,
                            });
                        });
                        self.ok(said);
                        self.refresh_cash_links(&seed);
                    }
                    Err(e) => self.fail(sentence(&network_error(&e))),
                }
            }

            CashLinkCommand::Claim { link, pin } => {
                let parsed = match read_cash_link(&link) {
                    Ok(l) => l,
                    Err(e) => return self.fail(link_problem(&e)),
                };
                let pin = Some(pin.trim()).filter(|p| !p.is_empty());
                match cash_link_claim_with_seed(&seed, &parsed, pin, ep) {
                    Ok(got) => {
                        mutate(&self.state, |s| {
                            s.cash_links.claimed = Some((parsed.claim_id, got.amount));
                            s.cash_links.looked = None;
                        });
                        self.ok(format!(
                            "Claimed {}. It's in your wallet now.",
                            shown(got.amount)
                        ));
                    }
                    Err(e) => self.fail(link_problem(&e)),
                }
            }

            CashLinkCommand::TakeBack(id) => {
                match cash_link_take_back_with_seed(&seed, &id, ep) {
                    Ok(amount) => self.ok(format!(
                        "Took back {}. It's in your wallet again.",
                        shown(amount)
                    )),
                    Err(e) => self.fail(sentence(&e)),
                }
                self.refresh_cash_links(&seed);
            }

            CashLinkCommand::Refresh
            | CashLinkCommand::DismissNew
            | CashLinkCommand::DismissClaimed
            | CashLinkCommand::Look(_) => {}
        }
    }

    /// Whether a received link's payment is still there. Derives nothing, so it needs no PIN
    /// and no wallet; a link that cannot be read is left to the screen to explain.
    fn look_at_cash_link(&self, text: &str) {
        let Ok(link) = read_cash_link(text) else {
            return;
        };
        if let Ok(state) = cash_link_state(&link, None, self.endpoint()) {
            mutate(&self.state, |s| {
                s.cash_links.looked = Some((link.claim_id, state));
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_pins_are_six_digits_and_differ() {
        let pins: Vec<String> = (0..50).map(|_| new_pin()).collect();
        for p in &pins {
            assert_eq!(p.len(), PIN_DIGITS);
            assert!(p.bytes().all(|b| b.is_ascii_digit()));
            assert!(xcr_sdk::cash_links::normalize_cash_link_pin(p).is_ok());
        }
        let mut distinct = pins.clone();
        distinct.sort();
        distinct.dedup();
        assert!(distinct.len() > 40, "fifty draws gave {distinct:?}");
    }

    #[test]
    fn neither_the_pin_nor_the_link_is_printed_by_debug() {
        let new = NewCashLink {
            claim_id: Hash32::from_bytes([1; 32]),
            url: "https://xcr-credits.com/claim#k=SECRETLINK".into(),
            text: "xcrcash1_SECRETLINK".into(),
            pin: Some("482913".into()),
            gift: Amount::from_credits(5).unwrap(),
            total_cost: Amount::from_credits(5).unwrap(),
            expiry_unix: 1_900_000_000,
        };
        let text = format!(
            "{new:?} {:?}",
            CashLinkCommand::Create {
                amount: new.gift,
                pin: PinChoice::Own("482913".into()),
                days: 7,
            }
        );
        assert!(
            !text.contains("482913") && !text.contains("SECRETLINK"),
            "{text}"
        );
    }

    #[test]
    fn a_retired_link_is_explained_plainly() {
        let said = link_problem(&CashLinkClaimError::Link(CashLinkError::RetiredVersion(1)));
        assert!(said.contains("older version of Credits"), "{said}");
        assert!(said.contains("goes back to the sender"), "{said}");
        assert!(!said.contains("version 1"), "{said}");
        // Any other problem keeps core's sentence.
        let other = CashLinkClaimError::AlreadyClaimed;
        assert_eq!(link_problem(&other), other.to_string());
    }

    #[test]
    fn reasons_read_as_sentences() {
        assert_eq!(sentence("the node refused: no"), "The node refused: no");
        assert_eq!(sentence(""), "");
    }
}
