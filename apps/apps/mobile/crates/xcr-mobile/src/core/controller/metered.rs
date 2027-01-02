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

//! Metered cheques: a cheque with a ceiling, cashed for what a meter reading says.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! Core's `cli_metered_check_*` functions open a wallet file by its path, which a phone does
//! not have, so this calls the layer beneath them with the unlocked seed: the rules and
//! signatures of `xcr_sdk::metered_cheques` and the node request. The meter keys are kept in
//! the same encrypted book core's `MeterBook` reads, beside the wallet's other data. A meter
//! key's secret never leaves this thread.

use std::path::PathBuf;

use xcr_p2p::{NodeRpcRequest, rpc_call};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::multipart_qr::{QR_PART_CHARS, split_into_parts};
use xcr_sdk::{
    MeterReading, MeteredCheque, format_utc_minute, sign_metered_cancel, sign_metered_cash,
};
use xcr_wallet::community::{is_on_chain, receipt_result};
use xcr_wallet::{MeterBook, cli_resolve_account_address_for_wallet};

use super::{Worker, mutate, network_error, now_secs, read};
use crate::core::net::Network;

mod book;

use book::{KIND_CANCELLED, append, cancelled_in, written};
pub use book::{meter_book_file, sign_reading, write_cheque};

/// Shortest and longest a metered cheque may be good for.
pub const MIN_VALID_SECS: u64 = 600;
pub const MAX_VALID_SECS: u64 = 30 * 86_400;
/// How many of the wallet's cheques the screen lists, newest first.
const LISTED: usize = 30;
/// How long a cash or a cancel waits for the node, as core's own calls do.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What the Metered cheques screen asks for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum MeteredCommand {
    Refresh,
    /// Writes a cheque to `payee` for up to `ceiling`, good for `valid_secs` from now.
    Write {
        payee: String,
        ceiling: Amount,
        valid_secs: u64,
    },
    /// Shows one of this wallet's cheques again, to pass to its payee.
    Show(Hash32),
    /// Signs the running total owed so far on one of this wallet's cheques.
    SignReading {
        check_id: Hash32,
        total: Amount,
    },
    DismissShown,
    Cancel(Hash32),
    /// Asks the network whether a received cheque was already cashed or cancelled.
    Look(String),
    /// Cashes a received cheque against a reading, as its payee.
    Cash {
        cheque: String,
        reading: String,
        amount: Amount,
    },
    DismissCashed,
}

impl MeteredCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh
            | Self::DismissShown
            | Self::DismissCashed
            | Self::Look(_)
            | Self::Show(_) => None,
            Self::Write { .. } => Some("Writing the cheque…"),
            Self::SignReading { .. } => Some("Signing the reading…"),
            Self::Cancel(_) => Some("Cancelling the cheque…"),
            Self::Cash { .. } => Some("Cashing the cheque…"),
        }
    }
}

/// Where one of this wallet's cheques stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChequeState {
    /// Not cashed, not cancelled, and not past its expiry.
    Open,
    /// Past its expiry without being cashed: it can no longer be cashed.
    Expired,
    /// This wallet cancelled it.
    Cancelled,
    /// Closed on the network and not cancelled from this phone: the payee cashed it (or the
    /// wallet cancelled it from another device).
    Cashed,
    /// The network could not be asked.
    Unknown,
}

/// One cheque this wallet wrote, without its meter key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenCheque {
    pub check_id: Hash32,
    pub payee: Address,
    pub max_amount: Amount,
    pub expiry_unix: u64,
    /// The highest running total signed so far.
    pub last_reading: Option<Amount>,
    pub state: ChequeState,
}

impl WrittenCheque {
    pub fn is_open(&self) -> bool {
        matches!(self.state, ChequeState::Open | ChequeState::Unknown)
    }
}

/// A cheque or a reading ready to pass to the payee: as text, and cut into QR codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownCode {
    pub check_id: Hash32,
    /// The running total, for a reading; `None` for the cheque itself.
    pub reading: Option<Amount>,
    pub text: String,
    pub qr_parts: Vec<String>,
}

impl ShownCode {
    fn new(check_id: Hash32, reading: Option<Amount>, text: String) -> Self {
        let qr_parts = split_into_parts(&text, QR_PART_CHARS).unwrap_or_default();
        Self {
            check_id,
            reading,
            text,
            qr_parts,
        }
    }
}

/// Everything the Metered cheques screen shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeteredView {
    pub loaded: bool,
    /// The wallet and network everything here belongs to.
    pub owner: Option<(Address, Network)>,
    /// Cheques this wallet wrote, newest first.
    pub written: Vec<WrittenCheque>,
    pub shown: Option<ShownCode>,
    /// The received cheque last looked up, and whether the network has it as cashed or
    /// cancelled.
    pub looked: Option<(Hash32, bool)>,
    /// The received cheque last cashed, and what was paid.
    pub cashed: Option<(Hash32, Amount)>,
}

/// A reason from the rules as a sentence: it starts with a capital and ends with a stop.
fn sentence(why: &str) -> String {
    let mut c = why.trim().chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return String::new(),
    };
    if !s.ends_with(['.', '!', '?']) {
        s.push('.');
    }
    s
}

/// The node's reasons for refusing a cash, in this app's words (`xcr-node`'s metered cheque
/// handler). Anything else is passed on as a sentence.
fn cash_refusal(why: &str) -> String {
    if why.contains("no Pocket to be paid into") {
        String::from(
            "This wallet isn't open on the network yet, so it can't be paid this way. Receive any \
             payment first, then cash the cheque again.",
        )
    } else if why.contains("bounced") {
        String::from(
            "The cheque bounced: the payer's wallet doesn't hold enough right now. It isn't used \
             up, so you can try again before it expires.",
        )
    } else if why.contains("already cashed or cancelled") {
        String::from("This cheque was already cashed or cancelled. It pays nothing more.")
    } else {
        sentence(why)
    }
}

impl Worker {
    fn meter_book(&self) -> PathBuf {
        let st = read(&self.state);
        meter_book_file(&self.paths.data(), &st.address, st.network.tag())
    }

    fn refresh_metered(&self, seed: &[u8; 32]) {
        let book = self.meter_book();
        let ep = self.endpoint();
        let now = now_secs();
        let cancelled = cancelled_in(&book, seed);
        let written: Vec<WrittenCheque> = MeterBook::load(&book, seed)
            .written
            .into_iter()
            .rev()
            .take(LISTED)
            .map(|w| {
                let state = if cancelled.contains(&w.check_id.to_hex()) {
                    ChequeState::Cancelled
                } else {
                    match is_on_chain(&w.check_id, ep) {
                        Ok(true) => ChequeState::Cashed,
                        Ok(false) if now > w.expiry_unix => ChequeState::Expired,
                        Ok(false) => ChequeState::Open,
                        Err(_) if now > w.expiry_unix => ChequeState::Expired,
                        Err(_) => ChequeState::Unknown,
                    }
                };
                WrittenCheque {
                    check_id: w.check_id,
                    payee: w.payee,
                    max_amount: w.max_amount,
                    expiry_unix: w.expiry_unix,
                    last_reading: w.last_reading,
                    state,
                }
            })
            .collect();
        mutate(&self.state, |s| {
            // Another wallet or network: nothing shown before belongs to this one.
            let here = Some((s.address, s.network));
            if s.metered.owner != here {
                s.metered = MeteredView {
                    owner: here,
                    ..MeteredView::default()
                };
            }
            s.metered.written = written;
            s.metered.loaded = true;
        });
    }

    pub(super) fn handle_metered(&self, cmd: MeteredCommand) {
        match cmd {
            MeteredCommand::DismissShown => {
                return mutate(&self.state, |s| s.metered.shown = None);
            }
            MeteredCommand::DismissCashed => {
                return mutate(&self.state, |s| s.metered.cashed = None);
            }
            MeteredCommand::Look(text) => {
                // The cheque's signature is checked by the screen; this only asks the network.
                if let Some(id) = xcr_wallet::metered_check_id_of(&text)
                    && let Ok(closed) = is_on_chain(&id, self.endpoint())
                {
                    mutate(&self.state, |s| s.metered.looked = Some((id, closed)));
                }
                return;
            }
            MeteredCommand::Refresh => {
                // A background refresh stays quiet while the wallet is locked.
                let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
                if let Some(seed) = seed {
                    self.refresh_metered(&seed);
                }
                return;
            }
            _ => {}
        }
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let chain = self.chain();
        let book = self.meter_book();
        let shown = |a: Amount| read(&self.state).show(a);
        match cmd {
            MeteredCommand::Write {
                payee,
                ceiling,
                valid_secs,
            } => {
                if !(MIN_VALID_SECS..=MAX_VALID_SECS).contains(&valid_secs) {
                    return self.fail("Pick how long the cheque is good for.");
                }
                let pin_wallet = self.handle_pin_wallet_path();
                let to = match cli_resolve_account_address_for_wallet(Some(&pin_wallet), &payee, ep)
                {
                    Ok(a) => a,
                    Err(e) => return self.fail(sentence(&network_error(&e))),
                };
                if to == read(&self.state).address {
                    return self.fail("A cheque to yourself pays nobody. Enter who it's for.");
                }
                // The same check core makes before a cheque is written (the shield).
                let shield = xcr_wallet::recipient_shield::ShieldTo::both(&payee, to);
                if let Err(e) = xcr_wallet::recipient_shield::gate(&seed, &shield, ceiling) {
                    return self.fail(sentence(&e.to_string()));
                }
                let expiry = now_secs().saturating_add(valid_secs);
                match write_cheque(&chain, &book, &seed, to, ceiling, expiry) {
                    Ok(check) => {
                        mutate(&self.state, |s| {
                            s.metered.shown =
                                Some(ShownCode::new(check.check_id, None, check.to_uri()));
                        });
                        // What happens next and when, and the way back (Undo, or Cancel on
                        // the cheque until it is cashed).
                        self.ok_with_undo(
                            format!(
                                "Cheque written. Pass it to the payee. Nothing is paid until they cash it, once, by {}.",
                                format_utc_minute(expiry)
                            ),
                            crate::core::Undo::CancelCheque(check.check_id),
                        );
                        self.refresh_metered(&seed);
                    }
                    Err(e) => self.fail(sentence(&e)),
                }
            }

            MeteredCommand::Show(id) => match written(&chain, &book, &seed, &id) {
                Ok((_, check)) => mutate(&self.state, |s| {
                    s.metered.shown = Some(ShownCode::new(id, None, check.to_uri()));
                }),
                Err(e) => self.fail(sentence(&e)),
            },

            MeteredCommand::SignReading { check_id, total } => {
                match sign_reading(&chain, &book, &seed, &check_id, total) {
                    Ok(reading) => {
                        mutate(&self.state, |s| {
                            s.metered.shown =
                                Some(ShownCode::new(check_id, Some(total), reading.to_uri()));
                        });
                        self.ok(format!(
                            "Reading signed. The payee can cash up to {}.",
                            shown(total)
                        ));
                        self.refresh_metered(&seed);
                    }
                    Err(e) => self.fail(sentence(&e)),
                }
            }

            MeteredCommand::Cancel(id) => {
                let check = match written(&chain, &book, &seed, &id) {
                    Ok((_, c)) => c,
                    Err(e) => return self.fail(sentence(&e)),
                };
                let (actor_pubkey, actor_sig) = sign_metered_cancel(&chain, &seed, &id);
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::CashOrCancelMeteredCheck {
                        is_cancel: true,
                        check_bytes: check.to_bytes(),
                        check_id: id,
                        actor_pubkey,
                        actual_amount: Amount::ZERO,
                        reading_amount: Amount::ZERO,
                        reading_sig: Vec::new(),
                        actor_sig,
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok(_) => {
                        if let Err(e) =
                            append(&book, &seed, KIND_CANCELLED, Amount::ZERO, id.to_hex())
                        {
                            log::warn!("couldn't note the cancelled cheque: {e}");
                        }
                        mutate(&self.state, |s| {
                            if s.metered.shown.as_ref().is_some_and(|c| c.check_id == id) {
                                s.metered.shown = None;
                            }
                        });
                        self.ok("Cheque cancelled. It can no longer be cashed.");
                    }
                    Err(e) => self.fail(sentence(&e)),
                }
                self.refresh_metered(&seed);
            }

            MeteredCommand::Cash {
                cheque,
                reading,
                amount,
            } => {
                let Some(check) = MeteredCheque::from_uri(&chain, &cheque) else {
                    return self.fail("That isn't a metered cheque, or it was changed on the way.");
                };
                let Some(read_ing) = MeterReading::from_uri(&reading) else {
                    return self.fail("That isn't a meter reading. Ask the payer for it again.");
                };
                let (actor_pubkey, actor_sig) =
                    match sign_metered_cash(&chain, &seed, &check, &read_ing, amount) {
                        Ok(x) => x,
                        Err(e) => return self.fail(sentence(&e.to_string())),
                    };
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::CashOrCancelMeteredCheck {
                        is_cancel: false,
                        check_bytes: check.to_bytes(),
                        check_id: check.check_id,
                        actor_pubkey,
                        actual_amount: amount,
                        reading_amount: read_ing.cumulative_amount,
                        reading_sig: read_ing.meter_sig,
                        actor_sig,
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok((paid, _)) => {
                        mutate(&self.state, |s| {
                            s.metered.cashed = Some((check.check_id, paid));
                            s.metered.looked = Some((check.check_id, true));
                        });
                        self.ok(format!("Cashed {}. It's in your wallet now.", shown(paid)));
                    }
                    Err(e) => self.fail(cash_refusal(&e)),
                }
            }

            MeteredCommand::Refresh
            | MeteredCommand::DismissShown
            | MeteredCommand::DismissCashed
            | MeteredCommand::Look(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_code_is_cut_into_qr_codes_that_join_back() {
        let check = MeteredCheque::issue(
            &Network::Testnet.profile().chain_domain(),
            &[0x45; 32],
            Address::from_bytes([0x46; 32]),
            Amount::from_credits(5).unwrap(),
            1_900_000_000,
            xcr_sdk::meter_keypair(&[0x47; 32]).public_key(),
            [0x48; 16],
        )
        .unwrap();
        let shown = ShownCode::new(check.check_id, None, check.to_uri());
        assert!(shown.qr_parts.len() > 1);
        let mut joined = xcr_sdk::multipart_qr::PartCollector::new();
        let mut whole = None;
        for p in &shown.qr_parts {
            if let xcr_sdk::multipart_qr::PartProgress::Complete(t) = joined.add(p) {
                whole = Some(t);
            }
        }
        assert_eq!(whole.as_deref(), Some(shown.text.as_str()));
    }

    #[test]
    fn the_nodes_refusals_of_a_cash_read_plainly() {
        let no_account = cash_refusal(
            "contract rejected: the payee has no Pocket to be paid into (open one, then cash again)",
        );
        assert!(
            !no_account.contains("Pocket") && no_account.contains("again"),
            "{no_account}"
        );
        assert!(
            cash_refusal(
                "the cheque bounced: the drawer's Pocket does not hold the amount and the fee"
            )
            .contains("try again")
        );
        assert_eq!(
            cash_refusal("the cheque has expired"),
            "The cheque has expired."
        );
    }

    #[test]
    fn reasons_read_as_sentences() {
        assert_eq!(
            sentence("the amount is above the ceiling"),
            "The amount is above the ceiling."
        );
        assert_eq!(sentence("Done."), "Done.");
    }
}
