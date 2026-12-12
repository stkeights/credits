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

//! What a validator must remember so that an instant payment and a seal can never both take
//! the same money (`docs/CONSENSUS_PONC.md` §4.3).
//!
//! A payment is final once members holding a quorum of the committee's weight have voted for
//! it. A seal's contract operations are final once the same committee has decided the seal.
//! The two are decided separately, so an Account's owner could try to spend one balance both
//! ways at once: a payment to a shop and, say, an HTLC lock, each of which the Account can
//! afford alone. Two rules, kept by every honest validator, make that impossible:
//!
//! 1. **A payment vote binds the seal vote.** While a validator has voted for a payment that
//!    it has not yet seen applied, it votes for no seal that reserves the payer's Account at or
//!    before that payment's number ([`xcr_p2p::SealReserves`]). The payment may be certified
//!    without this validator ever hearing so; a seal that ran operations on the Account first
//!    could leave the certified payment with nothing to take.
//! 2. **A seal vote binds payment votes.** Once a validator has voted for a seal, it votes for
//!    no payment from any Account that seal reserves until the epoch is sealed. After that it
//!    judges payments against the Account as the seal left it.
//!
//! A certified payment and a decided seal each need more than two thirds of the committee's
//! weight, so they share an honest validator, and that validator did one before the other.
//! Whichever came first, one of the two rules stopped it doing the second. So of a payment and
//! a seal that reserve the same Account at the same payment number, at most one is ever final,
//! and every node applies them in the same order: the Account's first `n` payments, then the
//! seal that reserves it at `n`, then its later payments.
//!
//! Both rules have to survive a restart, or a validator that restarted between its two votes
//! would break them without knowing. So what they depend on is written to disk, and has
//! reached the disk, before the vote that creates it is sent: the payments voted for and not
//! yet applied, and the Accounts reserved by seals voted for in the active epoch.
//!
//! **A payment that is never finished** would hold its Account's operations back for as long as
//! validators remember their votes for it. A validator that refuses a seal for such a payment
//! therefore takes the payment up itself: it asks the committee for the votes the payer's
//! wallet never collected. The payer signed the payment, so finishing it is what the payer
//! asked for.

use super::*;

const PAYMENT_GUARDS_FILE: &str = "payment_guards.bin";
const PAYMENT_GUARDS_MAGIC: [u8; 8] = *b"XCRPGRD1";
/// The shortest time between two attempts by this node to finish the same payment.
const ADOPT_EVERY: Duration = Duration::from_secs(3);
/// Where the replies to a payment this node took up itself are addressed: nowhere.
const NO_CLIENT: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// A payment this validator has voted for, kept whole so that the vote survives a restart and
/// so that the node can finish the payment if its sender does not.
#[derive(Clone)]
pub(crate) struct LockedPayment {
    pub(crate) tx: Transaction,
    pub(crate) value_commitment: [u8; 32],
    pub(crate) bulletproof_672: Vec<u8>,
}

impl LockedPayment {
    fn slot(&self) -> Option<(Address, u64)> {
        fast_path_slot(&self.tx)
    }

    fn to_message(&self, request_id: u64) -> P2pMessage {
        P2pMessage::QuorumVoteRequest {
            request_id,
            tx: self.tx.clone(),
            value_commitment: self.value_commitment,
            bulletproof_672: self.bulletproof_672.clone(),
        }
    }
}

/// The votes a validator is bound by: see the module documentation.
///
/// On disk they are a journal: a vote is added to the end of the file, and the file has reached
/// the disk before the vote is sent. After each seal the journal is written out afresh without
/// the votes that no longer bind.
#[derive(Default)]
pub(crate) struct PaymentGuards {
    /// Payments voted for and not yet applied, by payer/input slot `(address, nonce_or_zero)`.
    locked: BTreeMap<(Address, u64), LockedPayment>,
    /// The epoch `frozen` and `frozen_stealth` belong to.
    frozen_epoch: EpochId,
    /// The Accounts reserved by seals this validator voted for in `frozen_epoch`.
    frozen: BTreeSet<Address>,
    /// The stealth outputs reserved by seals this validator voted for in `frozen_epoch` (`IFR-10`).
    frozen_stealth: BTreeSet<Address>,
    /// Journal entries not yet on disk.
    unsaved: Vec<u8>,
    /// The journal, open for adding to.
    journal: Option<fs::File>,
    /// When this node last took up each unfinished payment.
    adopted_at: BTreeMap<(Address, u64), Instant>,
    /// The number of remembered payments at which applied ones are next cleared from memory.
    tidy_at: usize,
}

const ENTRY_FROZEN_EPOCH: u8 = 1;
const ENTRY_FROZEN_ACCOUNT: u8 = 2;
const ENTRY_LOCKED_PAYMENT: u8 = 3;
const ENTRY_FROZEN_STEALTH: u8 = 4;
/// Remembered payments are checked against the ledger once this many have gathered.
const TIDY_LOCKED_AT: usize = 4_096;

impl PaymentGuards {
    /// The Accounts whose payments this validator must not vote for in `epoch`.
    pub(crate) fn frozen_in(&self, epoch: EpochId) -> Option<&BTreeSet<Address>> {
        (self.frozen_epoch == epoch && !self.frozen.is_empty()).then_some(&self.frozen)
    }

    /// The stealth outputs whose `DirectStealthTransfer`s this validator must not vote for in
    /// `epoch` (`IFR-10`, rule 2).
    pub(crate) fn frozen_stealth_in(&self, epoch: EpochId) -> Option<&BTreeSet<Address>> {
        (self.frozen_epoch == epoch && !self.frozen_stealth.is_empty())
            .then_some(&self.frozen_stealth)
    }

    /// Whether a locked unapplied `DirectStealthTransfer` currently guards `stealth_addr` (`IFR-10`, rule 1).
    pub(crate) fn has_locked_stealth(&self, stealth_addr: &Address) -> bool {
        self.locked.contains_key(&(*stealth_addr, 0))
    }

    /// Checks whether `reserves` conflicts with any locked `DirectStealthTransfer` (`IFR-10`, rule 1).
    #[allow(dead_code)]
    pub(crate) fn blocked_stealth_reserve(
        &self,
        reserves: &xcr_p2p::SealReserves,
    ) -> Option<Address> {
        reserves
            .stealth
            .iter()
            .find_map(|&(addr, _)| self.has_locked_stealth(&addr).then_some(addr))
    }

    #[allow(dead_code)]
    fn freeze(&mut self, epoch: EpochId, accounts: impl IntoIterator<Item = Address>) {
        self.freeze_reserves(epoch, accounts, std::iter::empty());
    }

    pub(crate) fn freeze_reserves(
        &mut self,
        epoch: EpochId,
        accounts: impl IntoIterator<Item = Address>,
        stealth: impl IntoIterator<Item = Address>,
    ) {
        if self.frozen_epoch != epoch {
            self.frozen_epoch = epoch;
            self.frozen.clear();
            self.frozen_stealth.clear();
            Self::frozen_epoch_entry(epoch, &mut self.unsaved);
        }
        for account in accounts {
            if self.frozen.insert(account) {
                Self::frozen_account_entry(&account, &mut self.unsaved);
            }
        }
        for output in stealth {
            if self.frozen_stealth.insert(output) {
                Self::frozen_stealth_entry(&output, &mut self.unsaved);
            }
        }
    }

    pub(crate) fn lock(&mut self, payment: LockedPayment) {
        let Some(slot) = payment.slot() else {
            return;
        };
        if let std::collections::btree_map::Entry::Vacant(vacant) = self.locked.entry(slot) {
            Self::locked_payment_entry(&payment, &mut self.unsaved);
            vacant.insert(payment);
        }
    }

    fn frozen_epoch_entry(epoch: EpochId, out: &mut Vec<u8>) {
        out.push(ENTRY_FROZEN_EPOCH);
        out.extend_from_slice(&epoch.0.to_le_bytes());
    }

    fn frozen_account_entry(account: &Address, out: &mut Vec<u8>) {
        out.push(ENTRY_FROZEN_ACCOUNT);
        out.extend_from_slice(account.as_bytes());
    }

    fn frozen_stealth_entry(output: &Address, out: &mut Vec<u8>) {
        out.push(ENTRY_FROZEN_STEALTH);
        out.extend_from_slice(output.as_bytes());
    }

    fn locked_payment_entry(payment: &LockedPayment, out: &mut Vec<u8>) {
        let encoded = payment.to_message(0).encode();
        out.push(ENTRY_LOCKED_PAYMENT);
        out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        out.extend_from_slice(&encoded);
    }

    /// The whole journal for what is held now.
    fn encode(&self) -> Vec<u8> {
        let mut out = PAYMENT_GUARDS_MAGIC.to_vec();
        Self::frozen_epoch_entry(self.frozen_epoch, &mut out);
        for account in &self.frozen {
            Self::frozen_account_entry(account, &mut out);
        }
        for output in &self.frozen_stealth {
            Self::frozen_stealth_entry(output, &mut out);
        }
        for payment in self.locked.values() {
            Self::locked_payment_entry(payment, &mut out);
        }
        out
    }

    /// Reads a journal. An entry cut short at the end is one whose vote was never sent (the
    /// vote waits for the journal to reach the disk), so reading stops there.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes.strip_prefix(&PAYMENT_GUARDS_MAGIC)?;
        let mut guards = Self::default();
        fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (head, tail) = rest.split_at_checked(n)?;
            *rest = tail;
            Some(head)
        }
        let entry = |rest: &mut &[u8], guards: &mut Self| -> Option<()> {
            match take(rest, 1)?[0] {
                ENTRY_FROZEN_EPOCH => {
                    guards.frozen_epoch =
                        EpochId(u64::from_le_bytes(take(rest, 8)?.try_into().ok()?));
                    guards.frozen.clear();
                    guards.frozen_stealth.clear();
                }
                ENTRY_FROZEN_ACCOUNT => {
                    guards
                        .frozen
                        .insert(Address::from_bytes(take(rest, 32)?.try_into().ok()?));
                }
                ENTRY_FROZEN_STEALTH => {
                    guards
                        .frozen_stealth
                        .insert(Address::from_bytes(take(rest, 32)?.try_into().ok()?));
                }
                ENTRY_LOCKED_PAYMENT => {
                    let len = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?) as usize;
                    let P2pMessage::QuorumVoteRequest {
                        tx,
                        value_commitment,
                        bulletproof_672,
                        ..
                    } = P2pMessage::decode(take(rest, len)?)?
                    else {
                        return None;
                    };
                    let payment = LockedPayment {
                        tx,
                        value_commitment,
                        bulletproof_672,
                    };
                    guards.locked.entry(payment.slot()?).or_insert(payment);
                }
                _ => return None,
            }
            Some(())
        };
        while !rest.is_empty() && entry(&mut rest, &mut guards).is_some() {}
        Some(guards)
    }

    /// The guards a validator saved before it last stopped.
    ///
    /// A missing file is an empty journal. A file that is present and will not decode is an
    /// error: starting with an empty journal would forget votes this validator is bound by.
    pub(crate) fn load(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join(PAYMENT_GUARDS_FILE);
        match fs::read(&path) {
            Ok(bytes) => Self::decode(&bytes).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} cannot be read; restore it before this validator votes again",
                        path.display()
                    ),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Adds what is new to the journal and waits for it to reach the disk. Called before the
    /// vote it records is sent. Does nothing when nothing is new.
    fn save(&mut self, data_dir: &Path) -> io::Result<()> {
        if self.unsaved.is_empty() {
            return Ok(());
        }
        if self.journal.is_none() {
            // The first save since the node started, or since the journal was last rewritten:
            // begin from a journal that holds exactly what is held now.
            return self.rewrite(data_dir);
        }
        let Some(journal) = self.journal.as_mut() else {
            return Ok(());
        };
        let written = journal
            .write_all(&self.unsaved)
            .and_then(|()| journal.sync_data());
        if written.is_err() {
            // The file may now end in half an entry; the next save starts it afresh.
            self.journal = None;
        }
        written?;
        self.unsaved.clear();
        Ok(())
    }

    /// Writes the journal out afresh, holding exactly what is held now.
    fn rewrite(&mut self, data_dir: &Path) -> io::Result<()> {
        self.journal = None;
        let tmp = data_dir.join(format!("{PAYMENT_GUARDS_FILE}.tmp"));
        let path = data_dir.join(PAYMENT_GUARDS_FILE);
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&self.encode())?;
        file.sync_all()?;
        drop(file);
        xcr_durable_fs::rename_durably(&tmp, &path)?;
        self.journal = Some(fs::OpenOptions::new().append(true).open(&path)?);
        self.unsaved.clear();
        Ok(())
    }
}

/// Whether a node can run a seal's operations with what it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReserveCheck {
    /// Accounts that have made fewer payments here than the seal says, with the number this
    /// node has: payments are still on their way.
    pub(crate) accounts_behind: Vec<(Address, u64)>,
    /// Stealth outputs holding less here than the seal reserves.
    pub(crate) stealth_behind: Vec<Address>,
    /// An Account that has made more payments here than the seal says. The seal's operations
    /// cannot run on this ledger.
    pub(crate) account_ahead: Option<Address>,
}

impl ReserveCheck {
    pub(crate) fn ready(&self) -> bool {
        self.accounts_behind.is_empty()
            && self.stealth_behind.is_empty()
            && self.account_ahead.is_none()
    }
}

/// Compares what `reserves` says a seal's operations start from with what `ledger` holds.
pub(crate) fn check_reserves(
    reserves: &xcr_p2p::SealReserves,
    ledger: &PersistentLedger,
) -> ReserveCheck {
    let mut check = ReserveCheck::default();
    for &(account, payments_made) in &reserves.account_nonce_pins {
        let here = ledger
            .accounts
            .get(&account)
            .map_or(0, |held| held.state.nonce);
        if here < payments_made {
            check.accounts_behind.push((account, here));
        } else if here > payments_made {
            check.account_ahead.get_or_insert(account);
        }
    }
    for &(output, amount) in &reserves.stealth {
        let here = ledger
            .stealth_utxos
            .get(&output)
            .copied()
            .unwrap_or(Amount::ZERO);
        if here < amount {
            check.stealth_behind.push(output);
        }
    }
    check
}

/// A direct stealth spend applies only while the live output holds the signed input.
/// After a credit changes that amount the certified spend can never apply, and its vote
/// must be dropped so a replacement spend and a seal claim can use the coins.
fn direct_stealth_spend_cannot_apply(ledger: &PersistentLedger, tx: &Transaction) -> bool {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        ..
    } = &tx.kind
    else {
        return false;
    };
    ledger
        .stealth_utxos
        .get(input_one_time_address)
        .is_some_and(|live| live != input_amount)
}

/// Drops payment votes that have been applied or can no longer be applied.
fn release_applied_payment_votes(
    chain: &ChainDomain,
    ledger: &PersistentLedger,
    locked: &mut BTreeMap<(Address, u64), LockedPayment>,
    equivocation: &mut BTreeMap<(Address, u64), Hash32>,
    adopted_at: &mut BTreeMap<(Address, u64), Instant>,
) {
    let signed_by_an_old_key: Vec<((Address, u64), Hash32)> = locked
        .iter()
        .filter(|((account, _), _)| ledger.key_records.contains_key(account))
        .filter(|(_, payment)| {
            SenderKey::of(&payment.tx, ledger)
                .is_none_or(|key| check_fast_transfer_signature(chain, &payment.tx, &key).is_err())
        })
        .map(|(slot, payment)| (*slot, payment.tx.id))
        .collect();
    for (slot, tx_id) in signed_by_an_old_key {
        locked.remove(&slot);
        if equivocation.get(&slot) == Some(&tx_id) {
            equivocation.remove(&slot);
        }
    }
    // The output is still live, so the spent-nullifier check below does not see this vote.
    let amount_moved: Vec<((Address, u64), Hash32)> = locked
        .iter()
        .filter(|(_, payment)| direct_stealth_spend_cannot_apply(ledger, &payment.tx))
        .map(|(slot, payment)| (*slot, payment.tx.id))
        .collect();
    for (slot, tx_id) in amount_moved {
        locked.remove(&slot);
        if equivocation.get(&slot) == Some(&tx_id) {
            equivocation.remove(&slot);
        }
    }
    let slot_spent = |addr: &Address, number: u64, tx_id: &Hash32| {
        if ledger.finalized_txs.contains(tx_id) {
            return true;
        }
        if let Some(held) = ledger.accounts.get(addr) {
            return held.state.nonce > number;
        }
        number == 0
            && !ledger.stealth_utxos.contains_key(addr)
            && ledger.spent_nullifiers.contains(&domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V1",
                &[addr.as_bytes()],
            ))
    };
    locked.retain(|(addr, number), payment| !slot_spent(addr, *number, &payment.tx.id));
    equivocation.retain(|(addr, number), tx_id| !slot_spent(addr, *number, tx_id));
    adopted_at.retain(|slot, _| locked.contains_key(slot));
}

impl NodeState {
    /// Notes a payment this validator is about to vote for. The vote is signed only after
    /// [`Self::save_payment_guards`] has put the note on disk.
    pub(super) fn remember_locked_payment(
        &mut self,
        tx: &Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: &[u8],
    ) {
        self.payment_guards.lock(LockedPayment {
            tx: tx.clone(),
            value_commitment,
            bulletproof_672: bulletproof_672.to_vec(),
        });
        // Payments that have since been applied need not stay in memory until the next seal.
        if self.payment_guards.locked.len() >= self.payment_guards.tidy_at.max(TIDY_LOCKED_AT) {
            self.forget_applied_payment_votes();
            self.payment_guards.tidy_at = self.payment_guards.locked.len() * 2;
        }
    }

    /// Puts this validator's guards on disk. Called before any payment vote is signed and
    /// before any seal vote is sent; if it fails, the vote must not go out.
    pub(super) fn save_payment_guards(&mut self) -> io::Result<()> {
        self.payment_guards.save(&self.cfg.data_dir)
    }

    /// Drops from memory the payment votes that no longer bind: the payment has been applied,
    /// or can no longer be (the Account has moved past its number, its key has changed, or a
    /// direct stealth output no longer holds the signed amount).
    ///
    /// A key change runs in a seal that reserves the Account, so no seal that changed the key
    /// was decided while members holding a quorum had voted for one of its later payments
    /// (rule 1). Every member checks a payment against the Account's key as the ledger holds it
    /// now, so a payment signed by the old key and not yet final can never gather a quorum
    /// after the change: it is dropped (`docs/KEY_ROTATION_PLAN.md` §4, problem 3).
    ///
    /// A direct stealth spend is applied only while the output still holds the signed amount.
    /// A credit that arrives after a quorum has voted changes the amount and that spend can
    /// never apply. The vote and its equivocation lock are dropped then, so the coins can be
    /// spent again or claimed in a seal.
    fn forget_applied_payment_votes(&mut self) {
        release_applied_payment_votes(
            &self.chain,
            &self.ledger,
            &mut self.payment_guards.locked,
            &mut self.non_equivocation_locks,
            &mut self.payment_guards.adopted_at,
        );
    }

    /// Forgets the votes that no longer bind (payments applied or overtaken, and Accounts or
    /// stealth outputs frozen in an epoch that has been sealed) and writes the journal out without
    /// them. Called after each seal.
    pub(super) fn prune_payment_guards(&mut self) {
        self.forget_applied_payment_votes();
        if self.payment_guards.frozen_epoch != self.active_epoch {
            self.payment_guards.frozen.clear();
            self.payment_guards.frozen_stealth.clear();
            self.payment_guards.frozen_epoch = self.active_epoch;
        }
        if let Err(e) = self.payment_guards.rewrite(&self.cfg.data_dir) {
            eprintln!("[guards] could not save this validator's payment votes ({e})");
        }
    }

    /// Restores, after a restart, the votes this validator is bound by.
    pub(super) fn restore_payment_guards(&mut self) {
        for (slot, payment) in &self.payment_guards.locked {
            self.non_equivocation_locks
                .entry(*slot)
                .or_insert(payment.tx.id);
        }
        self.prune_payment_guards();
    }

    /// A payment of `account` numbered `from_number` or later that this validator has voted
    /// for, or holds a lock for, and has not seen applied.
    pub(super) fn unapplied_payment_vote(
        &self,
        account: Address,
        from_number: u64,
    ) -> Option<(u64, Hash32)> {
        self.non_equivocation_locks
            .range((account, from_number)..=(account, u64::MAX))
            .find(|(_, tx_id)| !self.ledger.finalized_txs.contains(tx_id))
            .map(|(&(_, number), &tx_id)| (number, tx_id))
    }

    /// A `DirectStealthTransfer` spending `stealth_addr` that this validator has voted for, or
    /// holds a lock for, and has not yet seen applied (`IFR-10`, rule 1).
    pub(super) fn unapplied_stealth_payment_vote(&self, stealth_addr: Address) -> Option<Hash32> {
        let slot = (stealth_addr, 0);
        let tx_id = self
            .non_equivocation_locks
            .get(&slot)
            .copied()
            .or_else(|| self.payment_guards.locked.get(&slot).map(|p| p.tx.id))?;
        (!self.ledger.finalized_txs.contains(&tx_id)).then_some(tx_id)
    }

    /// The first Account or stealth output among `reserves` that this validator must not let a
    /// seal reserve yet: it has voted for a fast-path payment from it that may still be certified
    /// (rule 1).
    pub(super) fn reserve_blocked_by_payment(
        &self,
        reserves: &xcr_p2p::SealReserves,
    ) -> Option<(Address, u64)> {
        if let Some(blocked_account) =
            reserves
                .account_nonce_pins
                .iter()
                .find_map(|&(account, payments_made)| {
                    self.unapplied_payment_vote(account, payments_made)
                        .map(|(number, _)| (account, number))
                })
        {
            return Some(blocked_account);
        }
        reserves.stealth.iter().find_map(|&(stealth_addr, _)| {
            self.unapplied_stealth_payment_vote(stealth_addr)
                .map(|_| (stealth_addr, 0))
        })
    }

    /// Records that this validator is voting for a seal that reserves `accounts` and `stealth`
    /// outputs, so that it votes for none of their fast-path payments until the epoch is sealed
    /// (rule 2), and puts that on disk. The seal vote is sent only if this succeeds.
    pub(super) fn freeze_reserved_inputs(
        &mut self,
        accounts: impl IntoIterator<Item = Address>,
        stealth: impl IntoIterator<Item = Address>,
    ) -> io::Result<()> {
        self.payment_guards
            .freeze_reserves(self.active_epoch, accounts, stealth);
        self.save_payment_guards()
    }

    /// Takes up a payment this validator voted for and whose sender never finished: asks the
    /// committee for its votes, as the node the sender first asked would have. If the payment
    /// is certified it is applied like any other and stops holding the Account back.
    pub(super) fn adopt_unfinished_payment(&mut self, account: Address, number: u64) {
        let slot = (account, number);
        let now = Instant::now();
        if self
            .payment_guards
            .adopted_at
            .get(&slot)
            .is_some_and(|at| now.saturating_duration_since(*at) < ADOPT_EVERY)
        {
            return;
        }
        let Some(payment) = self.payment_guards.locked.get(&slot).cloned() else {
            return;
        };
        if self.ledger.finalized_txs.contains(&payment.tx.id)
            || self
                .pending_votes
                .values()
                .any(|pending| pending.tx.id == payment.tx.id)
        {
            return;
        }
        let Some(committee) = &self.committee else {
            return;
        };
        self.payment_guards.adopted_at.insert(slot, now);
        let request_id = self.next_vote_req_id;
        self.next_vote_req_id += 1;
        if committee.get_member(&self.local_address).is_some() {
            self.vote_queue.push(QueuedVote {
                reply_to: None,
                request_id,
                tx_id: payment.tx.id,
            });
            self.vote_queue_since.get_or_insert_with(Instant::now);
        }
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &payment.to_message(request_id),
        );
        self.pending_votes.insert(
            request_id,
            PendingQuorumRequest {
                client_addr: NO_CLIENT,
                tx: payment.tx,
                value_commitment: payment.value_commitment,
                bulletproof_672: payment.bulletproof_672,
                votes: Vec::new(),
                signed_weight: 0,
                votes_epoch: committee.epoch,
                started_at: now,
                last_retry: now,
            },
        );
    }

    /// Whether `client` is a real client, not the stand-in for a payment this node took up
    /// itself ([`Self::adopt_unfinished_payment`]).
    pub(super) fn is_real_client(client: SocketAddr) -> bool {
        client != NO_CLIENT
    }

    /// A peer lacks payments into some stealth outputs that a seal reserves: send the certified
    /// payments this node still keeps that paid into them.
    pub(super) fn on_request_stealth_funding(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestStealthFunding { one_time_addresses } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        let wanted: BTreeSet<Address> = one_time_addresses.into_iter().collect();
        let replies: Vec<P2pMessage> = self
            .commit_tracker
            .by_id
            .values()
            .filter(|commit| {
                wanted
                    .iter()
                    .any(|addr| tx_funds_stealth_output(&commit.tx, addr))
            })
            .take(16)
            .map(CertifiedCommit::to_message)
            .collect();
        for reply in &replies {
            let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, reply);
        }
        Ok(Flow::Continue)
    }

    /// Asks peers for what this node lacks before it can run a seal's operations: the payments
    /// of Accounts that are behind the seal's count, and the payments into stealth outputs that
    /// hold less than the seal reserves. `from` is the peer most likely to have them.
    pub(super) fn request_reserved_inputs(
        &mut self,
        check: &ReserveCheck,
        from: Option<SocketAddr>,
    ) {
        let now = Instant::now();
        if self
            .last_reserve_request
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(200))
        {
            return;
        }
        self.last_reserve_request = Some(now);
        let mut requests: Vec<P2pMessage> = check
            .accounts_behind
            .iter()
            .take(32)
            .map(|&(sender, from_nonce)| P2pMessage::RequestSenderCommits { sender, from_nonce })
            .collect();
        for outputs in check
            .stealth_behind
            .chunks(xcr_p2p::p2p::MAX_REQUESTED_STEALTH_FUNDING)
        {
            requests.push(P2pMessage::RequestStealthFunding {
                one_time_addresses: outputs.to_vec(),
            });
        }
        for request in &requests {
            match from {
                Some(peer) => {
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, request);
                }
                None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, request),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payment(seed: u8, nonce: u64) -> LockedPayment {
        let from = Address::from_bytes([seed; 32]);
        let kind = TransactionKind::FastTransfer {
            from,
            to_stealth: Address::from_bytes([seed ^ 0xff; 32]),
            amount: Amount::from_bits(1_000),
            fee: Amount::from_bits(10),
            nonce,
            commitment: Hash32([7; 32]),
            innocence_nullifier: None,
            stealth_view_tag: 0,
        };
        LockedPayment {
            tx: Transaction {
                id: tx_signing_digest(&crate::test_chain(), &kind),
                kind,
                signature_bytes: vec![seed; 64],
            },
            value_commitment: [seed; 32],
            bulletproof_672: vec![seed; 672],
        }
    }

    #[test]
    fn a_validators_votes_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr_payment_guards_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut guards = PaymentGuards::default();
        for locked in [payment(1, 0), payment(1, 1), payment(2, 5)] {
            guards.lock(locked);
        }
        guards.freeze(EpochId(9), [Address::from_bytes([3; 32])]);
        guards.save(&dir).unwrap();

        let restored = PaymentGuards::load(&dir).unwrap();
        assert_eq!(
            restored.locked.keys().copied().collect::<Vec<_>>(),
            vec![
                (Address::from_bytes([1; 32]), 0),
                (Address::from_bytes([1; 32]), 1),
                (Address::from_bytes([2; 32]), 5),
            ]
        );
        assert_eq!(
            restored.locked[&(Address::from_bytes([2; 32]), 5)].tx.id,
            payment(2, 5).tx.id
        );
        // The Accounts a seal vote froze stay frozen in that epoch, and in no other.
        assert!(
            restored
                .frozen_in(EpochId(9))
                .is_some_and(|frozen| frozen.contains(&Address::from_bytes([3; 32])))
        );
        assert!(restored.frozen_in(EpochId(10)).is_none());
        // A later vote is added to the journal; one cut short by a crash was never sent, and
        // everything before it still counts.
        let mut again = restored;
        again.lock(payment(4, 2));
        again.save(&dir).unwrap();
        again.freeze(EpochId(9), [Address::from_bytes([5; 32])]);
        again.save(&dir).unwrap();
        let path = dir.join(PAYMENT_GUARDS_FILE);
        let whole = fs::read(&path).unwrap();
        let reread = PaymentGuards::load(&dir).unwrap();
        assert_eq!(reread.locked.len(), 4);
        assert_eq!(reread.frozen_in(EpochId(9)).map(BTreeSet::len), Some(2));
        fs::write(&path, &whole[..whole.len() - 7]).unwrap();
        let torn = PaymentGuards::load(&dir).unwrap();
        assert_eq!(torn.locked.len(), 4);
        assert_eq!(torn.frozen_in(EpochId(9)).map(BTreeSet::len), Some(1));
        // A file that is not a journal at all must not be treated as "no votes".
        fs::write(&path, b"not a journal").unwrap();
        assert!(PaymentGuards::load(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn freezing_in_a_new_epoch_releases_the_last_epochs_accounts() {
        let mut guards = PaymentGuards::default();
        let (a, b) = (Address::from_bytes([1; 32]), Address::from_bytes([2; 32]));
        guards.freeze(EpochId(4), [a]);
        guards.freeze(EpochId(4), [b]);
        assert_eq!(guards.frozen_in(EpochId(4)).map(BTreeSet::len), Some(2));
        guards.freeze(EpochId(5), [b]);
        assert_eq!(
            guards.frozen_in(EpochId(5)).cloned(),
            Some(BTreeSet::from([b]))
        );
    }

    #[test]
    fn direct_stealth_locks_and_frozen_stealth_reserves_survive_restart_and_release_on_new_epoch() {
        let dir =
            std::env::temp_dir().join(format!("xcr_payment_guards_stealth_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let input_ot = Address::from_bytes([0x41; 32]);
        let out_ot = Address::from_bytes([0x42; 32]);
        let kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: input_ot,
            input_amount: Amount::from_bits(5_000),
            spend_pub: [0x51; 32],
            stealth_tweak: [0x52; 32],
            outputs: vec![xcr_primitives::StealthTransferOutput {
                to_stealth: out_ot,
                stealth_view_tag: 9,
                amount: Amount::from_bits(4_990),
            }],
            fee: Amount::from_bits(10),
            expires_epoch: EpochId(15),
        };
        let tx_id = tx_signing_digest(&crate::test_chain(), &kind);
        let locked_direct = LockedPayment {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: vec![0x77; 65],
            },
            value_commitment: xcr_consensus::plain_wire_value_commitment(&tx_id),
            bulletproof_672: Vec::new(),
        };
        assert_eq!(locked_direct.slot(), Some((input_ot, 0)));

        let frozen_stealth_ot = Address::from_bytes([0x61; 32]);
        let frozen_account = Address::from_bytes([0x62; 32]);

        let mut guards = PaymentGuards::default();
        guards.lock(locked_direct);
        guards.freeze_reserves(EpochId(12), [frozen_account], [frozen_stealth_ot]);
        guards.save(&dir).unwrap();

        let restored = PaymentGuards::load(&dir).unwrap();
        assert!(restored.has_locked_stealth(&input_ot));
        assert_eq!(
            restored.blocked_stealth_reserve(&xcr_p2p::SealReserves {
                account_nonce_pins: Vec::new(),
                stealth: vec![(input_ot, Amount::from_bits(5_000))],
                pool: None,
            }),
            Some(input_ot)
        );
        assert_eq!(
            restored.frozen_stealth_in(EpochId(12)).cloned(),
            Some(BTreeSet::from([frozen_stealth_ot]))
        );
        assert_eq!(
            restored.frozen_in(EpochId(12)).cloned(),
            Some(BTreeSet::from([frozen_account]))
        );
        assert!(restored.frozen_stealth_in(EpochId(13)).is_none());

        let mut next = restored;
        next.freeze_reserves(EpochId(13), std::iter::empty(), [out_ot]);
        assert!(next.frozen_in(EpochId(13)).is_none());
        assert_eq!(
            next.frozen_stealth_in(EpochId(13)).cloned(),
            Some(BTreeSet::from([out_ot]))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn direct_locked(input: Address, amount: Amount, out_seed: u8) -> LockedPayment {
        let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
        let kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: input,
            input_amount: amount,
            spend_pub: [0x51; 32],
            stealth_tweak: [0x52; 32],
            outputs: vec![xcr_primitives::StealthTransferOutput {
                to_stealth: Address::from_bytes([out_seed; 32]),
                stealth_view_tag: 1,
                amount: amount.checked_sub(fee).unwrap(),
            }],
            fee,
            expires_epoch: EpochId(10),
        };
        let id = tx_signing_digest(&crate::test_chain(), &kind);
        LockedPayment {
            tx: Transaction {
                id,
                kind,
                signature_bytes: vec![out_seed; 64],
            },
            value_commitment: xcr_consensus::plain_wire_value_commitment(&id),
            bulletproof_672: Vec::new(),
        }
    }

    #[test]
    fn apply_finalized_direct_stealth_lock_drops_when_a_credit_changes_the_amount() {
        let dir =
            std::env::temp_dir().join(format!("xcr_payment_guards_credit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();

        let signed = Amount::from_bits(5_000);
        let extra = Amount::from_bits(250);
        let credited = Address::from_bytes([0x11; 32]);
        let exact = Address::from_bytes([0x22; 32]);
        let pending = Address::from_bytes([0x33; 32]);
        let spent = Address::from_bytes([0x44; 32]);
        ledger
            .append_batch(vec![
                WalRecord::KeepStealthRemainder {
                    one_time_address: credited,
                    amount: signed,
                },
                WalRecord::KeepStealthRemainder {
                    one_time_address: credited,
                    amount: extra,
                },
                WalRecord::KeepStealthRemainder {
                    one_time_address: exact,
                    amount: signed,
                },
                WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![domain_hash(
                        "XCR.STEALTH.CLAIM_NULL.V1",
                        &[spent.as_bytes()],
                    )],
                },
            ])
            .unwrap();
        let live = signed.checked_add(extra).unwrap();
        assert_eq!(ledger.stealth_utxos.get(&credited).copied(), Some(live));
        assert_eq!(ledger.stealth_utxos.get(&exact).copied(), Some(signed));
        assert!(!ledger.stealth_utxos.contains_key(&pending));
        assert!(!ledger.stealth_utxos.contains_key(&spent));

        let credited_vote = direct_locked(credited, signed, 0x71);
        let exact_vote = direct_locked(exact, signed, 0x72);
        let pending_vote = direct_locked(pending, signed, 0x73);
        let spent_vote = direct_locked(spent, signed, 0x74);
        let account_vote = payment(1, 5);
        let mut guards = PaymentGuards::default();
        let mut equivocation = BTreeMap::new();
        for vote in [
            credited_vote.clone(),
            exact_vote.clone(),
            pending_vote.clone(),
            spent_vote.clone(),
            account_vote.clone(),
        ] {
            let slot = vote.slot().unwrap();
            equivocation.insert(slot, vote.tx.id);
            guards.adopted_at.insert(slot, Instant::now());
            guards.lock(vote);
        }

        let replacement = direct_locked(credited, live, 0x99);
        let chain = crate::test_chain();
        let judge = |locks: &mut BTreeMap<(Address, u64), Hash32>| {
            validate_fast_transfer_state(
                &chain,
                &replacement.tx,
                &replacement.value_commitment,
                &[],
                &ledger,
                locks,
                false,
                xcr_primitives::MIN_BASE_FEE_BITS,
                EpochId(4),
                100,
                None,
                None,
            )
        };
        assert_eq!(
            judge(&mut equivocation),
            Err(PaymentRejection::EquivocationLock)
        );

        release_applied_payment_votes(
            &chain,
            &ledger,
            &mut guards.locked,
            &mut equivocation,
            &mut guards.adopted_at,
        );

        assert!(!guards.has_locked_stealth(&credited));
        assert!(!equivocation.contains_key(&(credited, 0)));
        assert!(!guards.adopted_at.contains_key(&(credited, 0)));
        assert_eq!(
            guards.blocked_stealth_reserve(&xcr_p2p::SealReserves {
                account_nonce_pins: Vec::new(),
                stealth: vec![(credited, live)],
                pool: None,
            }),
            None
        );
        assert!(
            !matches!(
                judge(&mut equivocation),
                Err(PaymentRejection::EquivocationLock)
            ),
            "a replacement spend of the credited output is no longer refused"
        );

        // The output still holds the signed amount, so that vote stays.
        assert!(guards.has_locked_stealth(&exact));
        assert_eq!(equivocation.get(&(exact, 0)), Some(&exact_vote.tx.id));
        // Not funded yet: the certified spend can still apply once the output arrives.
        assert!(guards.has_locked_stealth(&pending));
        assert_eq!(equivocation.get(&(pending, 0)), Some(&pending_vote.tx.id));
        // Already claimed: the base nullifier is spent and the output is gone.
        assert!(!guards.has_locked_stealth(&spent));
        assert!(!equivocation.contains_key(&(spent, 0)));
        // An unrelated account vote is left in place.
        let account_slot = account_vote.slot().unwrap();
        assert!(guards.locked.contains_key(&account_slot));
        assert_eq!(equivocation.get(&account_slot), Some(&account_vote.tx.id));
        assert!(guards.adopted_at.contains_key(&account_slot));
        assert!(guards.adopted_at.contains_key(&(exact, 0)));
        assert!(!guards.adopted_at.contains_key(&(spent, 0)));

        let _ = fs::remove_dir_all(&dir);
    }
}
