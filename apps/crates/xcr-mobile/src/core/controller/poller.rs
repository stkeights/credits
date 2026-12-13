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

//! The poller thread: refreshes balance and market data, checks the node in use against
//! others, and sweeps incoming private payments.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, PendingWithdrawal};
use xcr_wallet::atomic_swaps::{claim_htlc, claimable_htlcs};
use xcr_wallet::cli_scan_and_claim_stealth_v2_with_seed;
use xcr_wallet::fiat_escrow::SwapBoard;

use super::command::Command;
use super::shared::{Books, mutate, now_secs, read, toast};
use super::{Repaint, SeedSlot, Shared, cancellable, safety};
use crate::core::AUTO_LOCK_AFTER_SECS;
use crate::core::market::fetch_market;
use crate::core::net::{Network, Nodes, RpcPool};
use crate::core::state::Activity;
use crate::core::storage::{Paths, refresh_vault_for_network};

/// The node in use answered `req` with `mine`; checks it against a node introduced by someone
/// else. If they disagree, both are asked again (a payment may have landed in between); if they
/// still disagree, a third node decides and the odd one out is set aside, so one wrong or hostile
/// node can't show the wallet a false balance for long. Returns the answer to show.
fn checked_against_others(
    p: &mut RpcPool,
    req: &NodeRpcRequest,
    mine: NodeRpcResponse,
) -> NodeRpcResponse {
    let key = |r: &NodeRpcResponse| match r {
        NodeRpcResponse::AccountInfo {
            found,
            balance,
            nonce,
            ..
        } => Some((*found, *balance, *nonce)),
        _ => None,
    };
    let Some((other, theirs)) = p.second_opinion(req, &[]) else {
        return mine;
    };
    if key(&theirs) == key(&mine) {
        return mine;
    }
    let mine = p.call(req).unwrap_or(mine);
    let theirs = p.ask(other, req).unwrap_or(theirs);
    if key(&theirs) == key(&mine) {
        return mine;
    }
    let Some((_, deciding)) = p.second_opinion(req, &[other]) else {
        return mine;
    };
    if key(&deciding) == key(&theirs) {
        log::warn!("the node in use disagreed with two others; moving off it");
        p.move_off_current();
        theirs
    } else {
        if key(&deciding) == key(&mine) {
            p.report_wrong(other);
        }
        mine
    }
}

pub(super) struct Poller {
    pub(super) paths: Arc<Paths>,
    pub(super) books: Books,
    pub(super) state: Shared,
    pub(super) seed: SeedSlot,
    pub(super) nodes: Nodes,
    pub(super) foreground: Arc<AtomicBool>,
    pub(super) backgrounded_at: Arc<Mutex<Option<Instant>>>,
    pub(super) cmd_tx: mpsc::Sender<Command>,
    pub(super) repaint: Repaint,
}

const TICK: Duration = Duration::from_secs(4);

/// Every ten minutes or so, a short list of nodes asks for introductions.
const INTRODUCE_EVERY_TICKS: u64 = 150;

/// About every half minute, the balance is checked against a second node.
const CHECK_EVERY_TICKS: u64 = 8;

/// About every half minute, a co-pilot's wallet looks for payments to watch.
const GUARD_EVERY_TICKS: u64 = 8;

impl Poller {
    pub(super) fn run(self, poke: mpsc::Receiver<()>) {
        let mut pool: Option<RpcPool> = None;
        let mut tick: u64 = 0;
        let mut not_mine: HashSet<Address> = HashSet::new();
        let mut scope: Option<(Address, Network)> = None;
        // The outbox: loaded for each wallet, and sent once the phone is back online.
        let mut outbox = super::outbox::Trigger::default();
        // Your own computer as the first choice of node, for the wallet that is open.
        let mut home = super::home_node::Watch::default();
        // The queued Safety Vault withdrawals this poller last read, to see which ones the node
        // pays out.
        let mut vault_seen: Option<(Address, Vec<PendingWithdrawal>)> = None;

        loop {
            match poke.recv_timeout(TICK) {
                Ok(()) => {
                    // A poke after resume or a network switch: start from a fresh socket.
                    if let Some(p) = pool.as_mut() {
                        p.reset();
                    }
                    tick = 0;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => tick += 1,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if !self.foreground.load(Ordering::Relaxed) {
                // Proactively scrub the unlocked seed while in the background once the auto-lock
                // deadline passes, without waiting for the app to be brought back to foreground.
                let mut at = self.backgrounded_at.lock().unwrap();
                if at.is_some_and(|t| t.elapsed().as_secs() >= AUTO_LOCK_AFTER_SECS) {
                    at.take();
                    drop(at);
                    if read(&self.state).ready() {
                        let _ = self.cmd_tx.send(Command::Lock);
                    }
                }
                continue;
            }
            let st = read(&self.state);
            home.tick(&self.state, &self.paths, &self.nodes, &st, tick);
            if !st.ready() {
                continue;
            }
            // A short list asks for introductions now and then (built-in seeds only introduce).
            if tick.is_multiple_of(INTRODUCE_EVERY_TICKS) {
                self.nodes.introduce_if_short(st.network);
            }
            if pool.as_ref().is_none_or(|p| p.network() != st.network) {
                pool = Some(RpcPool::new(st.network, self.nodes.clone()));
            }
            let p = pool.as_mut().expect("pool set above");
            p.prefer_home();
            if scope != Some((st.address, st.network)) {
                not_mine.clear();
                scope = Some((st.address, st.network));
            }

            self.poll_balance(
                p,
                st.address,
                tick.is_multiple_of(CHECK_EVERY_TICKS),
                &mut vault_seen,
            );
            if let Some(c) = outbox.tick(&read(&self.state), now_secs()) {
                let _ = self.cmd_tx.send(Command::Outbox(c));
            }
            if tick.is_multiple_of(2) {
                self.poll_market(p, st.address);
                self.poll_swaps(p, st.address);
                // Lightning locks of ours past their time limit come back (`lightning.rs`).
                if let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) {
                    let dir = self.paths.data();
                    super::lightning::take_back_due(
                        &self.state,
                        &self.books,
                        &dir,
                        &seed,
                        p.endpoint(),
                    );
                }
                let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
                // A plan's status is told only to a query its owner signed.
                if let Some(seed) = &seed {
                    safety::poll_legacy_status(&self.state, seed, p.endpoint());
                }
                cancellable::refresh(
                    &self.state,
                    &self.paths,
                    st.address,
                    seed.as_ref(),
                    p.endpoint(),
                );
            }
            if tick.is_multiple_of(4) {
                self.sweep_incoming(p, &mut not_mine);
            }
            if tick.is_multiple_of(GUARD_EVERY_TICKS) {
                self.poll_guards(p);
            }
            (self.repaint)();
        }
    }

    fn poll_balance(
        &self,
        p: &mut RpcPool,
        addr: Address,
        check: bool,
        vault_seen: &mut Option<(Address, Vec<PendingWithdrawal>)>,
    ) {
        let telem = p.call(&NodeRpcRequest::GetNetworkTelemetry);
        let req = NodeRpcRequest::GetAccount { address: addr };
        let mut account = p.call(&req);
        if check && let Ok(mine) = account {
            account = Ok(checked_against_others(p, &req, mine));
        }
        let vault_wire = xcr_wallet::vault::fetch_vault_state(p.endpoint(), &addr).ok();
        let endpoint = p.endpoint().to_string();
        let synced_vault = vault_wire.as_ref().map(safety::vault_state_from_wire);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        // Keep the tax history in step with the total XCR balance (Account + Safety Vault, queued
        // withdrawals included) so moving funds into or out of your own Safety Vault isn't misread
        // as an incoming payment. Both halves come from this reading: a Safety Vault not yet read
        // from the node would make the first total too small and the next one look like income.
        if let (Some(wire), Some(v), Some(seed)) = (&vault_wire, &synced_vault, seed) {
            let before = match vault_seen.take() {
                Some((owner, pending)) if owner == addr => pending,
                _ => {
                    let st = read(&self.state);
                    if st.address == addr {
                        st.vault.pending.clone()
                    } else {
                        Vec::new()
                    }
                }
            };
            let account_seen = match &account {
                Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) => {
                    Some(if *found { *balance } else { Amount::ZERO })
                }
                _ => None,
            };
            let total_in_vault = v
                .pending
                .iter()
                .fold(v.balance, |s, w| s.saturating_add(w.amount));
            let wrote = self.books.current(&self.paths.data(), &self.state, |b| {
                for w in safety::paid_out(&before, wire, addr) {
                    safety::record_paid_out(b, &seed, w);
                }
                account_seen
                    .and_then(|account| b.observe(&seed, account.saturating_add(total_in_vault)))
            });
            if let Some((kind, amount)) = wrote {
                safety::alert(&self.state, kind, amount);
            }
            *vault_seen = Some((addr, v.pending.clone()));
        }
        let saved_vault = mutate(&self.state, |st| {
            if st.address != addr {
                return None;
            }
            st.endpoint = endpoint;
            st.online = telem.is_ok() || account.is_ok();
            if let Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) = telem {
                st.epoch = epoch.0;
            }
            let mut to_save = None;
            if let Some(v) = synced_vault {
                if st.vault != v {
                    to_save = Some((st.network, v.clone()));
                }
                st.vault = v;
            }
            let cur_vault_total = st.total_in_vault();
            if let Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) = account {
                let account_bal = if found { balance } else { Amount::ZERO };
                let new = account_bal.saturating_add(cur_vault_total);
                if st.last_sync.is_some() && new > st.balance {
                    let delta = new.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                    let shown = st.show(delta);
                    st.activity.push_front(Activity {
                        text: format!("Received +{shown}"),
                        ok: true,
                        at_unix: now_secs(),
                    });
                    st.activity.truncate(40);
                }
                st.balance = new;
                st.last_sync = Some(Instant::now());
            } else if to_save.is_some() {
                st.balance = st.available().saturating_add(cur_vault_total);
            }
            to_save
        });
        if let (Some((net, v)), Some(seed)) = (saved_vault, seed) {
            refresh_vault_for_network(&self.paths, net, &seed, &v);
        }
    }

    fn poll_market(&self, p: &mut RpcPool, addr: Address) {
        if let Some(m) = fetch_market(p, addr) {
            let feeds = m.feeds.clone();
            mutate(&self.state, |st| st.market = m);
            if let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) {
                super::tax::stamp_new_payments(
                    &self.paths.data(),
                    &self.books,
                    &self.state,
                    &seed,
                    &feeds,
                );
            }
        }
    }

    /// Swap and fiat boards, and claims any incoming swap one of our secrets unlocks.
    fn poll_swaps(&self, p: &mut RpcPool, addr: Address) {
        let board = SwapBoard::fetch(addr, &mut |req| p.call(req));
        let is_unlocked = self.seed.lock().unwrap().is_some();
        if let Some(htlcs) = &board.htlcs {
            let snap = read(&self.state);
            let unlocked_for_addr =
                is_unlocked && !snap.locked && snap.initialized && snap.address == addr;
            if unlocked_for_addr {
                let secrets = snap.swaps.local_secrets.clone();
                let active_net = snap.network;
                for (h, preimage) in claimable_htlcs(htlcs, &addr, &secrets) {
                    let expected_min =
                        super::swaps::expected_min_swap_bits(addr, active_net, h.hashlock);
                    if !super::swaps::should_auto_claim_htlc(true, &addr, &h, expected_min) {
                        continue;
                    }
                    if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                        claim_htlc(h.escrow_id, preimage, p.endpoint())
                    {
                        mutate(&self.state, |st| {
                            let shown = st.show(h.amount);
                            toast(st, format!("Swap complete: received {shown}"), true);
                        });
                    }
                }
            }
        }
        if !board.is_empty() {
            mutate(&self.state, |st| {
                let st = &mut *st;
                board.apply(&mut st.swaps, &mut st.fiat);
            });
        }
    }

    /// The co-pilot's pass (`safety/shield.rs`), after the sweep so its notes are on file.
    fn poll_guards(&self, p: &mut RpcPool) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        safety::shield::poll(&self.state, &self.paths.data(), &seed, p.endpoint());
        // The same for every wallet: one that guards nobody asks the network nothing.
        safety::sos::poll(&self.state, &self.paths.data(), &seed, p.endpoint());
    }

    /// Finds and claims incoming private (stealth) payments.
    fn sweep_incoming(&self, p: &mut RpcPool, not_mine: &mut HashSet<Address>) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        if let Ok((_, matches)) =
            cli_scan_and_claim_stealth_v2_with_seed(&seed, p.endpoint(), true, Some(not_mine))
        {
            // A co-pilot's or a guardian's message rides on a payment of a few bits: kept for
            // the passes that read them, and not shown as money someone sent.
            let st = read(&self.state);
            let stub = safety::shield::notes_stub(&self.paths.data(), &st.address, st.network);
            let is_note = |memo: &Option<String>| {
                memo.as_deref()
                    .is_some_and(safety::shield::is_protocol_note)
            };
            for m in matches.iter().filter(|m| m.2 && is_note(&m.4)) {
                safety::shield::keep_note(&stub, &seed, m.4.as_deref().unwrap_or(""));
            }
            let matches: Vec<_> = matches.into_iter().filter(|m| !is_note(&m.4)).collect();
            for (_, amount, _, _, memo) in matches.iter().filter(|m| m.2) {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        &seed,
                        xcr_sdk::kind_for_private_payment(memo.as_deref()),
                        *amount,
                        "Private payment",
                        memo.as_deref().unwrap_or(""),
                    );
                });
                let kind = xcr_sdk::kind_for_private_payment(memo.as_deref());
                safety::alert(&self.state, kind, *amount);
            }
            // A payment that came with a till's or an order's label gets its own line, so the
            // shop sees where it came in (`core::tills`); the rest are added up as before.
            let (labelled, total) = crate::core::tills::split_incoming(
                matches
                    .iter()
                    .filter(|m| m.2)
                    .map(|m| (m.1, m.4.as_deref())),
            );
            if !labelled.is_empty() || !total.is_zero() {
                mutate(&self.state, |st| {
                    for (amount, label) in &labelled {
                        let shown = st.show(*amount);
                        toast(st, format!("Received {shown} for {label}"), true);
                    }
                    if !total.is_zero() {
                        let shown = st.show(total);
                        toast(st, format!("Received a private payment of {shown}"), true);
                    }
                });
            }
        }
    }
}
