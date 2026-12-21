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

//! [`Worker`]: what the newer command handlers (Split, pledges in stages, cash links, metered
//! cheques, trading keys and dated pre-signed sends) share on the command thread: the unlocked
//! seed, the wallet's data folder and node, the toasts, and the spendable check.
//!
//! These handlers say the same as Credits Mobile's, so the helpers here read the same too.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_primitives::{Address, Amount};

use super::dispatch::CommandCtx;
use super::snapshot::{ActiveNetworkMode, SharedUiState, mode_net_tag};
use super::{mutate_state, read_state, record_in_book, set_toast};

/// The network fee of one payment.
pub fn fee() -> Amount {
    Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An amount without its unit, as typed into a form or read by core ("12.5").
pub fn plain_xcr(a: Amount) -> String {
    let (w, f) = a.display_parts();
    let f = f.trim_end_matches('0').trim_end_matches('.');
    format!("{}{f}", w.replace(',', ""))
}

/// A failure to reach the node in plain words; anything else as the error says it.
pub fn network_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected | HostUnreachable | NetworkUnreachable => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

/// A reason from the rules or the node as a sentence: a capital first and a stop at the end.
pub fn sentence(why: &str) -> String {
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

/// The command thread's view of the wallet for one command.
#[derive(Clone, Copy)]
pub(super) struct Worker<'a> {
    pub(super) ctx: &'a CommandCtx<'a>,
}

impl<'a> Worker<'a> {
    pub(super) fn new(ctx: &'a CommandCtx<'a>) -> Self {
        Self { ctx }
    }

    pub(super) fn state(&self) -> &SharedUiState {
        self.ctx.state
    }

    /// The unlocked seed, without a word when the wallet is locked (background refreshes).
    pub(super) fn seed_quiet(&self) -> Option<[u8; 32]> {
        self.ctx
            .unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
    }

    /// The unlocked seed, or a toast asking to unlock. Never leaves this thread.
    pub(super) fn seed(&self) -> Option<[u8; 32]> {
        let seed = self.seed_quiet();
        if seed.is_none() {
            self.fail("Unlock wallet first.");
        }
        seed
    }

    pub(super) fn mode(&self) -> ActiveNetworkMode {
        read_state(self.ctx.state).active_mode
    }

    pub(super) fn chain(&self) -> xcr_primitives::ChainDomain {
        self.mode().chain_domain()
    }

    pub(super) fn address(&self) -> Address {
        read_state(self.ctx.state).account_address
    }

    /// "practice" or "mainnet", as the wallet's other files are named.
    pub(super) fn net_tag(&self) -> &'static str {
        mode_net_tag(self.mode())
    }

    /// Where this wallet's files go (the decoy session's folder while it is open).
    pub(super) fn data(&self) -> PathBuf {
        self.ctx.data_dir()
    }

    /// Scoped wallet anchor path for handle TOFU pinning (`<wallet>.handlepins`) and rotated
    /// account bindings.
    pub(super) fn handle_pin_wallet_path(&self) -> PathBuf {
        self.ctx.handle_pin_wallet_path()
    }

    pub(super) fn endpoint(&self) -> SocketAddr {
        self.ctx.wallet_rpc_endpoint(self.mode())
    }

    /// An amount as the screen shows it, dots while figures are hidden.
    pub(super) fn show(&self, a: Amount) -> String {
        read_state(self.ctx.state).display_amount(a)
    }

    pub(super) fn ok(&self, msg: impl Into<String>) {
        let msg = msg.into();
        mutate_state(self.ctx.state, |st| set_toast(st, msg, true));
    }

    /// [`Self::ok`], with the toast offering to undo it ([`super::Undo`]).
    pub(super) fn ok_with_undo(&self, msg: impl Into<String>, undo: super::Undo) {
        let msg = msg.into();
        mutate_state(self.ctx.state, |st| {
            super::snapshot::set_toast_with_undo(st, msg, undo);
        });
    }

    pub(super) fn fail(&self, msg: impl Into<String>) {
        let msg = msg.into();
        // Core's refusal by the scam shield, in the app's words.
        let msg = super::shield::plain_refusal(&msg).unwrap_or(msg);
        mutate_state(self.ctx.state, |st| set_toast(st, msg, false));
    }

    /// Whether `need` is spendable now; says why not if it isn't.
    pub(super) fn spendable_check(&self, need: Amount) -> bool {
        let st = read_state(self.ctx.state);
        let available = st.available_wallet_balance();
        if need > available {
            self.fail(format!(
                "Not enough available XCR. You need {} and have {} (vault funds aren't spendable).",
                st.display_amount(need),
                st.display_amount(available)
            ));
            return false;
        }
        true
    }

    /// Adds a line to the wallet's history (the tax records).
    pub(super) fn record(
        &self,
        seed: &[u8; 32],
        kind: &str,
        amount: Amount,
        reference: &str,
        memo: &str,
    ) {
        record_in_book(
            &self.ctx.data_dir(),
            self.ctx.state,
            seed,
            kind,
            amount,
            reference,
            memo,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_read_as_sentences() {
        assert_eq!(
            sentence("the amount is above the ceiling"),
            "The amount is above the ceiling."
        );
        assert_eq!(sentence("Done."), "Done.");
        assert_eq!(sentence(""), "");
    }

    #[test]
    fn plain_amounts_have_no_unit_or_separators() {
        let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
        assert_eq!(plain_xcr(Amount::from_bits(1_284_520_000 * m)), "1284.52");
        assert_eq!(plain_xcr(Amount::from_bits(5_000_000 * m)), "5");
        assert_eq!(plain_xcr(Amount::from_bits(1_234_567 * m)), "1.234567");
    }

    #[test]
    fn an_unreachable_node_is_said_plainly() {
        let e = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert!(network_error(&e).starts_with("Couldn't reach the network"));
        let other = std::io::Error::other("the node refused: no");
        assert_eq!(network_error(&other), "the node refused: no");
    }
}
