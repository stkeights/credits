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

//! What a validator must remember so that an instant payment and a seal can never both take
//! the same money (`docs/CONSENSUS_PONC.md` §4.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure cross-path `SealReserves`/fast-pay conflict checks and
//!   write-before-send vote admission delegate to `xcr_state_transition::fast_pay` and
//!   `xcr_state_transition::tx_driver`; this module retains live P2P adoption/request
//!   orchestration and durable `DurableGuardSink` journal file I/O.
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `payment_guards.bin` (`XCRPGRD1`) journal entry codecs
//!   delegate to `xcr_state::disk_formats`.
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
use xcr_state::disk_formats::{
    PAYMENT_GUARDS_FILE, PaymentGuardEntry, decode_payment_guards_journal,
    encode_payment_guard_entry_into, encode_payment_guards_journal,
};
pub(crate) use xcr_state_transition::fast_pay::ReserveCheck;
use xcr_state_transition::tx_driver::DurableGuardSink;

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

/// Remembered full-payload payments are checked against the ledger once this many have gathered.
const TIDY_LOCKED_AT: usize = 4_096;
/// Hard cap on full-payload [`LockedPayment`] entries (carrying `tx`, `signature_bytes`,
/// `value_commitment`, and `bulletproof_672`) retained in RAM & `payment_guards.bin` (`DA-C3 F-02`).
/// When exceeded, oldest full payloads are evicted while preserving their compact equivocation
/// slot hashes in `locked_slot_hashes` + `non_equivocation_locks` so anti-equivocation safety is
/// never weakened!
const MAX_LOCKED_PAYMENT_PAYLOADS: usize = 4_096;
/// Hard safety cap on compact equivocation slot-hash entries (`(Address, u64) -> (Hash32,
/// Option<EpochId>)`, ~48 B each) retained after pruning spent/expired entries (`DA-C3 F-02`).
const MAX_EQUIVOCATION_SLOT_HASHES: usize = 65_536;
/// Number of incremental journal appends after which `prune_payment_guards` compacts the log.
const PAYMENT_GUARDS_COMPACT_APPENDS: usize = 128;
/// Optional companion sidecar persisting payload-evicted equivocation slot hashes across restarts.
const PAYMENT_GUARD_SLOTS_FILE: &str = "payment_guard_slots.bin";
const PAYMENT_GUARD_SLOTS_MAGIC: [u8; 8] = *b"XCRPGSL1";
const PAYMENT_GUARD_SLOTS_VERSION_V2: u8 = 2;
const SLOT_HASH_ENTRY_LEN_V1: usize = 81;
const SLOT_HASH_ENTRY_LEN_V2: usize = 132;
const MAX_PAYMENT_GUARDS_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PAYMENT_GUARD_SLOTS_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Compact anti-equivocation slot metadata retained even after full payment payloads are evicted
/// from `PaymentGuards::locked`, preserving exact expiry, stealth-amount supersession, and
/// key-rotation supersession across payload eviction and restart (`DA-C3 F-02`, `RC-CORE-2-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LockedSlotMeta {
    pub(crate) tx_id: Hash32,
    pub(crate) expires_epoch: Option<EpochId>,
    pub(crate) min_stealth_amount: Option<Amount>,
    pub(crate) signer_pk: Option<PublicKey>,
}

impl LockedSlotMeta {
    pub(crate) fn from_tx(tx: &Transaction, signer_pk: Option<PublicKey>) -> Self {
        let min_stealth_amount = match &tx.kind {
            TransactionKind::DirectStealthTransfer { input_amount, .. } => Some(*input_amount),
            _ => None,
        };
        let account_signer_pk = match &tx.kind {
            TransactionKind::FastTransfer { .. } | TransactionKind::BatchFastTransfer { .. } => {
                signer_pk
            }
            _ => None,
        };
        Self {
            tx_id: tx.id,
            expires_epoch: tx.expires_epoch(),
            min_stealth_amount,
            signer_pk: account_signer_pk,
        }
    }
}

fn signature_scheme_to_u8(scheme: SignatureScheme) -> u8 {
    match scheme {
        SignatureScheme::AccountSchnorr25519 => 1,
        SignatureScheme::Ed25519 => 2,
        SignatureScheme::WotsPlusMerkle => 3,
        SignatureScheme::HybridSchnorr25519MlDsa65 => 4,
        SignatureScheme::HybridMultisig => 5,
        SignatureScheme::SlhDsa => 6,
        SignatureScheme::HybridMlDsa87 => 7,
        SignatureScheme::SlhDsa256s => 8,
    }
}

fn signature_scheme_from_u8(raw: u8) -> Option<SignatureScheme> {
    match raw {
        1 => Some(SignatureScheme::AccountSchnorr25519),
        2 => Some(SignatureScheme::Ed25519),
        3 => Some(SignatureScheme::WotsPlusMerkle),
        4 => Some(SignatureScheme::HybridSchnorr25519MlDsa65),
        5 => Some(SignatureScheme::HybridMultisig),
        6 => Some(SignatureScheme::SlhDsa),
        7 => Some(SignatureScheme::HybridMlDsa87),
        8 => Some(SignatureScheme::SlhDsa256s),
        _ => None,
    }
}

fn reject_symlink_or_reparse(path: &Path) -> io::Result<()> {
    match xcr_durable_fs::is_symlink_or_reparse(path) {
        Ok(true) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to follow symlink or reparse point at {}",
                path.display()
            ),
        )),
        Ok(false) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn encode_slot_hashes_sidecar(
    slots: &BTreeMap<(Address, u64), LockedSlotMeta>,
) -> io::Result<Vec<u8>> {
    // [RC-CORE-2-03]: Fail closed instead of silently truncating active anti-equivocation locks!
    if slots.len() > MAX_EQUIVOCATION_SLOT_HASHES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to truncate {} active payment guard slot hashes past cap {}",
                slots.len(),
                MAX_EQUIVOCATION_SLOT_HASHES
            ),
        ));
    }
    let count = slots.len();
    let mut out = Vec::with_capacity(13 + count * SLOT_HASH_ENTRY_LEN_V2 + 32);
    out.extend_from_slice(&PAYMENT_GUARD_SLOTS_MAGIC);
    out.push(PAYMENT_GUARD_SLOTS_VERSION_V2);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (&(addr, nonce), meta) in slots {
        out.extend_from_slice(addr.as_bytes());
        out.extend_from_slice(&nonce.to_le_bytes());
        out.extend_from_slice(meta.tx_id.as_bytes());
        match meta.expires_epoch {
            Some(ep) => {
                out.push(1);
                out.extend_from_slice(&ep.0.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        match meta.min_stealth_amount {
            Some(amt) => {
                out.push(1);
                out.extend_from_slice(&amt.bits().to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u128.to_le_bytes());
            }
        }
        match meta.signer_pk {
            Some(pk) => {
                out.push(1);
                out.push(signature_scheme_to_u8(pk.scheme));
                out.extend_from_slice(pk.merkle_root.as_bytes());
            }
            None => {
                out.push(0);
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
    }
    let checksum = xcr_crypto::sha3_256(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

type LockedSlotHashMap = BTreeMap<(Address, u64), LockedSlotMeta>;

fn decode_slot_hashes_sidecar(bytes: &[u8]) -> Option<LockedSlotHashMap> {
    if bytes.len() < 12 + 32 || bytes[..8] != PAYMENT_GUARD_SLOTS_MAGIC {
        return None;
    }
    // Prefer v2 (includes `min_stealth_amount` + `signer_pk` supersession metadata, `RC-CORE-2-04`)
    // when header version byte == 2, length matches exact v2 stride, and SHA3-256 checksum matches.
    if bytes.len() >= 13 + 32 && bytes[8] == PAYMENT_GUARD_SLOTS_VERSION_V2 {
        let count = u32::from_le_bytes(bytes[9..13].try_into().ok()?) as usize;
        if count <= MAX_EQUIVOCATION_SLOT_HASHES
            && let Some(body_len) = 13usize.checked_add(count.checked_mul(SLOT_HASH_ENTRY_LEN_V2)?)
            && bytes.len() == body_len.checked_add(32)?
            && bytes[body_len..] == xcr_crypto::sha3_256(&bytes[..body_len])
        {
            let mut out = BTreeMap::new();
            let mut at = 13usize;
            for _ in 0..count {
                let addr: [u8; 32] = bytes[at..at + 32].try_into().ok()?;
                let nonce = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().ok()?);
                let tx_id: [u8; 32] = bytes[at + 40..at + 72].try_into().ok()?;
                let has_exp = bytes[at + 72];
                let exp_u64 = u64::from_le_bytes(bytes[at + 73..at + 81].try_into().ok()?);
                let has_min_stealth = bytes[at + 81];
                let min_stealth_bits =
                    u128::from_le_bytes(bytes[at + 82..at + 98].try_into().ok()?);
                let has_signer_pk = bytes[at + 98];
                let signer_scheme = bytes[at + 99];
                let signer_root: [u8; 32] = bytes[at + 100..at + 132].try_into().ok()?;
                at += SLOT_HASH_ENTRY_LEN_V2;
                let expires_epoch = match has_exp {
                    0 => None,
                    1 => Some(EpochId(exp_u64)),
                    _ => return None,
                };
                let min_stealth_amount = match has_min_stealth {
                    0 => None,
                    1 => Some(Amount::from_bits(min_stealth_bits)),
                    _ => return None,
                };
                let signer_pk = match has_signer_pk {
                    0 => None,
                    1 => Some(PublicKey {
                        scheme: signature_scheme_from_u8(signer_scheme)?,
                        merkle_root: Hash32::from_bytes(signer_root),
                    }),
                    _ => return None,
                };
                out.insert(
                    (Address::from_bytes(addr), nonce),
                    LockedSlotMeta {
                        tx_id: Hash32::from_bytes(tx_id),
                        expires_epoch,
                        min_stealth_amount,
                        signer_pk,
                    },
                );
            }
            return Some(out);
        }
    }
    // Backward-compatible v1 reader (`8 B magic || 4 B count || count * 81 B || 32 B checksum`).
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let body_len = 12usize.checked_add(count.checked_mul(SLOT_HASH_ENTRY_LEN_V1)?)?;
    if count > MAX_EQUIVOCATION_SLOT_HASHES || bytes.len() != body_len.checked_add(32)? {
        return None;
    }
    let expected = xcr_crypto::sha3_256(&bytes[..body_len]);
    if bytes[body_len..] != expected {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut at = 12usize;
    for _ in 0..count {
        let addr: [u8; 32] = bytes[at..at + 32].try_into().ok()?;
        let nonce = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().ok()?);
        let tx_id: [u8; 32] = bytes[at + 40..at + 72].try_into().ok()?;
        let has_exp = bytes[at + 72];
        let exp_u64 = u64::from_le_bytes(bytes[at + 73..at + 81].try_into().ok()?);
        at += SLOT_HASH_ENTRY_LEN_V1;
        let expires_epoch = match has_exp {
            0 => None,
            1 => Some(EpochId(exp_u64)),
            _ => return None,
        };
        out.insert(
            (Address::from_bytes(addr), nonce),
            LockedSlotMeta {
                tx_id: Hash32::from_bytes(tx_id),
                expires_epoch,
                min_stealth_amount: None,
                signer_pk: None,
            },
        );
    }
    Some(out)
}

/// The votes a validator is bound by: see the module documentation.
///
/// On disk they are a journal: a vote is added to the end of the file, and the file has reached
/// the disk before the vote is sent. After a seal, the journal is rewritten ONLY when entries
/// were actually pruned, frozen reserves changed, or append compaction is due (`DA-C3 F-02`).
#[derive(Default)]
pub(crate) struct PaymentGuards {
    /// Full-payload payments voted for and not yet applied, bounded at `max_locked_payloads`
    /// (default [`MAX_LOCKED_PAYMENT_PAYLOADS`], `DA-C3 F-02`).
    locked: BTreeMap<(Address, u64), LockedPayment>,
    /// FIFO arrival order for bounding full-payload entries in `locked`.
    locked_order: VecDeque<(Address, u64)>,
    /// Compact equivocation slot hashes + supersession metadata retained even after full-payload
    /// metadata is evicted from `locked` (`DA-C3 F-02`, `RC-CORE-2-04`).
    locked_slot_hashes: BTreeMap<(Address, u64), LockedSlotMeta>,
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
    /// True whenever in-memory state was pruned/evicted or loaded with excess journal history
    /// and requires a compacted rewrite on the next `prune_payment_guards` (`DA-C3 F-02`).
    journal_dirty: bool,
    /// Number of incremental append writes since the last compacted rewrite.
    appended_since_rewrite: usize,
    /// Number of new lock insertions since the last intra-epoch tidy pass (`RC-CORE-2-03`).
    inserts_since_tidy: usize,
    /// Optional override for `MAX_LOCKED_PAYMENT_PAYLOADS` in unit tests.
    max_locked_payloads_override: Option<usize>,
    /// Optional override for `MAX_EQUIVOCATION_SLOT_HASHES` in unit tests (`RC-CORE-2-03`).
    max_equivocation_slot_hashes_override: Option<usize>,
    /// When this node last took up each unfinished payment.
    adopted_at: BTreeMap<(Address, u64), Instant>,
    /// The number of total remembered slot locks at which applied ones are next cleared from memory.
    tidy_at: usize,
    #[cfg(test)]
    pub(crate) rewrite_count: usize,
    #[cfg(test)]
    pub(crate) tidy_runs: usize,
}

impl PaymentGuards {
    #[inline]
    fn max_locked_payloads(&self) -> usize {
        self.max_locked_payloads_override
            .unwrap_or(MAX_LOCKED_PAYMENT_PAYLOADS)
            .max(1)
    }

    #[inline]
    pub(crate) fn max_equivocation_slot_hashes(&self) -> usize {
        self.max_equivocation_slot_hashes_override
            .unwrap_or(MAX_EQUIVOCATION_SLOT_HASHES)
            .max(1)
    }

    /// Returns `true` iff `slot` is already locked or inserting a new lock stays strictly within
    /// `max_equivocation_slot_hashes()` (`RC-CORE-2-03`).
    #[inline]
    pub(crate) fn can_admit_slot(&self, slot: &(Address, u64)) -> bool {
        self.locked_slot_hashes.contains_key(slot)
            || self.locked_slot_hashes.len() < self.max_equivocation_slot_hashes()
    }

    #[cfg(test)]
    pub(crate) fn set_max_locked_payloads_for_test(&mut self, cap: usize) {
        self.max_locked_payloads_override = Some(cap.max(1));
    }

    #[cfg(test)]
    pub(crate) fn set_max_equivocation_slot_hashes_for_test(&mut self, cap: usize) {
        self.max_equivocation_slot_hashes_override = Some(cap.max(1));
    }

    #[cfg(test)]
    pub(crate) fn locked_payload_count(&self) -> usize {
        self.locked.len()
    }

    #[cfg(test)]
    pub(crate) fn locked_slot_hash_count(&self) -> usize {
        self.locked_slot_hashes.len()
    }

    #[cfg(test)]
    pub(crate) fn locked_slot_meta_for_test(
        &self,
        slot: &(Address, u64),
    ) -> Option<LockedSlotMeta> {
        self.locked_slot_hashes.get(slot).copied()
    }

    #[cfg(test)]
    pub(crate) fn is_journal_dirty(&self) -> bool {
        self.journal_dirty
    }

    /// Returns the locked transaction ID for `slot` from either full-payload `locked` or compact
    /// `locked_slot_hashes` (`DA-C3 F-02`).
    pub(crate) fn locked_tx_id(&self, slot: &(Address, u64)) -> Option<Hash32> {
        self.locked
            .get(slot)
            .map(|p| p.tx.id)
            .or_else(|| self.locked_slot_hashes.get(slot).map(|m| m.tx_id))
    }

    /// Enforces `self.locked.len() <= max_locked_payloads()` by evicting oldest full payloads
    /// while preserving their [`LockedSlotMeta`] in `self.locked_slot_hashes` (`DA-C3 F-02`,
    /// `RC-CORE-2-04`).
    fn enforce_locked_payload_cap(&mut self) {
        let cap = self.max_locked_payloads();
        while self.locked.len() > cap {
            let victim = self
                .locked_order
                .pop_front()
                .or_else(|| self.locked.keys().next().copied());
            let Some(evict_slot) = victim else {
                break;
            };
            if let Some(evicted) = self.locked.remove(&evict_slot) {
                self.locked_slot_hashes
                    .entry(evict_slot)
                    .or_insert_with(|| LockedSlotMeta::from_tx(&evicted.tx, None));
                self.adopted_at.remove(&evict_slot);
                self.journal_dirty = true;
            }
        }
        if self.locked.is_empty() {
            self.locked_order.clear();
        } else if self.locked_order.len() > self.locked.len().saturating_mul(2) {
            let live = &self.locked;
            self.locked_order.retain(|slot| live.contains_key(slot));
        }
    }

    fn insert_locked_in_memory_inner(
        &mut self,
        slot: (Address, u64),
        payment: LockedPayment,
        signer_pk: Option<PublicKey>,
        enforce_cap: bool,
    ) -> bool {
        if self.locked.contains_key(&slot) || self.locked_slot_hashes.contains_key(&slot) {
            return false;
        }
        let meta = LockedSlotMeta::from_tx(&payment.tx, signer_pk);
        self.locked_slot_hashes.insert(slot, meta);
        self.locked.insert(slot, payment);
        self.locked_order.push_back(slot);
        self.inserts_since_tidy = self.inserts_since_tidy.saturating_add(1);
        if enforce_cap {
            self.enforce_locked_payload_cap();
        }
        true
    }

    fn insert_locked_in_memory(
        &mut self,
        slot: (Address, u64),
        payment: LockedPayment,
        signer_pk: Option<PublicKey>,
    ) -> bool {
        self.insert_locked_in_memory_inner(slot, payment, signer_pk, true)
    }

    /// Whether `prune_payment_guards` needs to rewrite `payment_guards.bin` (`DA-C3 F-02`).
    fn needs_compaction_rewrite(&self) -> bool {
        self.journal_dirty
            || !self.unsaved.is_empty()
            || self.appended_since_rewrite >= PAYMENT_GUARDS_COMPACT_APPENDS
    }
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
    #[cfg(test)]
    pub(crate) fn has_locked_stealth(&self, stealth_addr: &Address) -> bool {
        self.locked_tx_id(&(*stealth_addr, 0)).is_some()
    }

    /// Checks whether `reserves` conflicts with any locked `DirectStealthTransfer` (`IFR-10`, rule 1).
    #[allow(dead_code)]
    pub(crate) fn blocked_stealth_reserve(
        &self,
        reserves: &xcr_p2p::SealReserves,
    ) -> Option<Address> {
        xcr_state_transition::fast_pay::blocked_stealth_reserve(reserves, &self.locked)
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
            let _ = encode_payment_guard_entry_into(
                &PaymentGuardEntry::FrozenEpoch(epoch),
                &mut self.unsaved,
            );
        }
        for account in accounts {
            if self.frozen.insert(account) {
                let _ = encode_payment_guard_entry_into(
                    &PaymentGuardEntry::FrozenAccount(account),
                    &mut self.unsaved,
                );
            }
        }
        for output in stealth {
            if self.frozen_stealth.insert(output) {
                let _ = encode_payment_guard_entry_into(
                    &PaymentGuardEntry::FrozenStealth(output),
                    &mut self.unsaved,
                );
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn lock(&mut self, payment: LockedPayment) {
        self.lock_with_signer(payment, None);
    }

    pub(crate) fn lock_with_signer(
        &mut self,
        payment: LockedPayment,
        signer_pk: Option<PublicKey>,
    ) {
        let Some(slot) = payment.slot() else {
            return;
        };
        if !self.locked.contains_key(&slot) && !self.locked_slot_hashes.contains_key(&slot) {
            let encoded = payment.to_message(0).encode();
            let _ = encode_payment_guard_entry_into(
                &PaymentGuardEntry::LockedPayment(&encoded),
                &mut self.unsaved,
            );
            self.insert_locked_in_memory(slot, payment, signer_pk);
        }
    }

    /// The whole journal for what is held now.
    fn encode(&self) -> io::Result<Vec<u8>> {
        let encoded_msgs: Vec<Vec<u8>> = self
            .locked
            .values()
            .map(|p| p.to_message(0).encode())
            .collect();
        encode_payment_guards_journal(
            self.frozen_epoch,
            &self.frozen,
            &self.frozen_stealth,
            encoded_msgs.iter().map(Vec::as_slice),
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "locked payment messages exceed u32 length",
            )
        })
    }

    /// Reads a journal. An entry cut short at the end is one whose vote was never sent (the
    /// vote waits for the journal to reach the disk), so reading stops there.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let entries = decode_payment_guards_journal(bytes)?;
        let total_entries = entries.len();
        let mut guards = Self::default();
        for entry in entries {
            match entry {
                PaymentGuardEntry::FrozenEpoch(epoch) => {
                    guards.frozen_epoch = epoch;
                    guards.frozen.clear();
                    guards.frozen_stealth.clear();
                }
                PaymentGuardEntry::FrozenAccount(account) => {
                    guards.frozen.insert(account);
                }
                PaymentGuardEntry::FrozenStealth(output) => {
                    guards.frozen_stealth.insert(output);
                }
                PaymentGuardEntry::LockedPayment(raw_msg) => {
                    let Some(P2pMessage::QuorumVoteRequest {
                        tx,
                        value_commitment,
                        bulletproof_672,
                        ..
                    }) = P2pMessage::decode(raw_msg)
                    else {
                        break;
                    };
                    let payment = LockedPayment {
                        tx,
                        value_commitment,
                        bulletproof_672,
                    };
                    let Some(slot) = payment.slot() else {
                        break;
                    };
                    // [RC-CORE-2B-04]: Defer `enforce_locked_payload_cap()` until
                    // `restore_payment_guards()` backfills `signer_pk` and runs initial
                    // supersession pruning across ALL decoded payloads (`payment_guards.bin` is
                    // already size-capped at `MAX_PAYMENT_GUARDS_FILE_BYTES`).
                    guards.insert_locked_in_memory_inner(slot, payment, None, false);
                }
            }
        }
        guards.inserts_since_tidy = 0;
        let minimal_entries =
            1 + guards.frozen.len() + guards.frozen_stealth.len() + guards.locked.len();
        if total_entries > minimal_entries || guards.locked.len() > guards.max_locked_payloads() {
            guards.journal_dirty = true;
        }
        Some(guards)
    }

    /// The guards a validator saved before it last stopped.
    ///
    /// A missing file is an empty journal. A file that is present and will not decode is an
    /// error: starting with an empty journal would forget votes this validator is bound by.
    /// Strictly uses `xcr_durable_fs::read_regular_nofollow` to refuse symlinks/reparse points
    /// (`RC-CORE-2-02`).
    pub(crate) fn load(data_dir: &Path) -> io::Result<Self> {
        let path = data_dir.join(PAYMENT_GUARDS_FILE);
        let mut guards =
            match xcr_durable_fs::read_regular_nofollow(&path, MAX_PAYMENT_GUARDS_FILE_BYTES) {
                Ok(bytes) => Self::decode(&bytes).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} cannot be read; restore it before this validator votes again",
                            path.display()
                        ),
                    )
                })?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
                Err(e) => return Err(e),
            };
        let slots_path = data_dir.join(PAYMENT_GUARD_SLOTS_FILE);
        match xcr_durable_fs::read_regular_nofollow(&slots_path, MAX_PAYMENT_GUARD_SLOTS_FILE_BYTES)
        {
            Ok(bytes) => {
                let extra = decode_slot_hashes_sidecar(&bytes).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} cannot be read; restore it before this validator votes again",
                            slots_path.display()
                        ),
                    )
                })?;
                // [RC-CORE-2B-04]: Merge missing `signer_pk`, `min_stealth_amount`, and
                // `expires_epoch` from `payment_guard_slots.bin` into existing entries loaded from
                // an older pre-rewrite `payment_guards.bin` after a mid-rewrite crash.
                for (slot, val) in extra {
                    guards
                        .locked_slot_hashes
                        .entry(slot)
                        .and_modify(|existing| {
                            if existing.tx_id == val.tx_id {
                                if existing.signer_pk.is_none() {
                                    existing.signer_pk = val.signer_pk;
                                }
                                if existing.min_stealth_amount.is_none() {
                                    existing.min_stealth_amount = val.min_stealth_amount;
                                }
                                if existing.expires_epoch.is_none() {
                                    existing.expires_epoch = val.expires_epoch;
                                }
                            }
                        })
                        .or_insert(val);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(guards)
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
        self.appended_since_rewrite = self.appended_since_rewrite.saturating_add(1);
        Ok(())
    }

    /// Records a payment lock whose `XCRPGRD1` journal entry has already been durably flushed via
    /// [`PaymentGuardJournalSink`], enforcing the bounded full-payload cap (`DA-C3 F-02`) while
    /// preserving every equivocation slot hash and compact supersession metadata (`RC-CORE-2-04`).
    #[allow(dead_code)]
    pub(crate) fn record_persisted_lock(&mut self, slot: (Address, u64), payment: LockedPayment) {
        self.insert_locked_in_memory(slot, payment, None);
    }

    pub(crate) fn record_persisted_lock_with_signer(
        &mut self,
        slot: (Address, u64),
        payment: LockedPayment,
        signer_pk: Option<PublicKey>,
    ) {
        self.insert_locked_in_memory(slot, payment, signer_pk);
    }

    /// Appends a pre-encoded `XCRPGRD1` entry to `payment_guards.bin` and `fsync`s it BEFORE any
    /// fast-pay validator vote is signed or transmitted.
    fn append_raw_entry_and_fsync(
        &mut self,
        data_dir: &Path,
        encoded_entry: &[u8],
    ) -> io::Result<()> {
        if self.journal.is_none() {
            self.rewrite(data_dir)?;
        }
        let Some(journal) = self.journal.as_mut() else {
            return Err(io::Error::other("payment guards journal handle missing"));
        };
        let written = (|| -> io::Result<()> {
            if !self.unsaved.is_empty() {
                journal.write_all(&self.unsaved)?;
            }
            journal.write_all(encoded_entry)?;
            journal.sync_data()
        })();
        if written.is_err() {
            self.journal = None;
        }
        written?;
        self.unsaved.clear();
        self.appended_since_rewrite = self.appended_since_rewrite.saturating_add(1);
        Ok(())
    }

    /// Drops expired or applied payment votes (test hook for `11 HIGH-05`).
    #[cfg(test)]
    pub(super) fn release_applied_for_test(
        &mut self,
        chain: &ChainDomain,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
        equivocation: &mut BTreeMap<(Address, u64), Hash32>,
    ) {
        let _ = release_applied_payment_votes(
            chain,
            ledger,
            active_epoch,
            &mut self.locked,
            &mut self.locked_order,
            &mut self.locked_slot_hashes,
            equivocation,
            &mut self.adopted_at,
        );
    }

    /// Writes the journal out afresh, holding exactly what is held now (and persisting any
    /// payload-evicted equivocation slot hashes in `payment_guard_slots.bin`, `DA-C3 F-02`).
    ///
    /// [RC-CORE-2-02]: Strict crash-safe write ordering + nofollow reopen:
    /// - When `!evicted_slots.is_empty()`: durably write `payment_guard_slots.bin` **STRICTLY
    ///   BEFORE** replacing `payment_guards.bin`, so a power cut mid-rewrite NEVER deletes newly
    ///   evicted anti-equivocation locks!
    /// - When `evicted_slots.is_empty()`: replace `payment_guards.bin` **FIRST** and remove
    ///   `payment_guard_slots.bin` **SECOND**!
    /// - Reopen the append handle via `xcr_durable_fs::open_or_create_rw_nofollow` + `SeekFrom::End(0)`.
    fn rewrite(&mut self, data_dir: &Path) -> io::Result<()> {
        use std::io::{Seek, SeekFrom};
        self.journal = None;
        let path = data_dir.join(PAYMENT_GUARDS_FILE);
        let slots_path = data_dir.join(PAYMENT_GUARD_SLOTS_FILE);
        reject_symlink_or_reparse(&path)?;
        reject_symlink_or_reparse(&slots_path)?;
        let evicted_slots: BTreeMap<(Address, u64), LockedSlotMeta> = self
            .locked_slot_hashes
            .iter()
            .filter(|(slot, _)| !self.locked.contains_key(*slot))
            .map(|(&slot, &meta)| (slot, meta))
            .collect();
        if evicted_slots.is_empty() {
            xcr_durable_fs::replace_file_durably(&path, &self.encode()?)?;
            let _ = fs::remove_file(&slots_path);
        } else {
            let encoded_slots = encode_slot_hashes_sidecar(&evicted_slots)?;
            xcr_durable_fs::replace_file_durably(&slots_path, &encoded_slots)?;
            xcr_durable_fs::replace_file_durably(&path, &self.encode()?)?;
        }
        let mut f = xcr_durable_fs::open_or_create_rw_nofollow(&path)?;
        f.seek(SeekFrom::End(0))?;
        self.journal = Some(f);
        self.unsaved.clear();
        self.journal_dirty = false;
        self.appended_since_rewrite = 0;
        #[cfg(test)]
        {
            self.rewrite_count = self.rewrite_count.saturating_add(1);
        }
        Ok(())
    }
}

/// Thin local [`DurableGuardSink`] writing & `fsync`ing `XCRPGRD1` entries into
/// `<data_dir>/payment_guards.bin` BEFORE [`xcr_state_transition::tx_driver::admit_and_persist_fast_pay_vote`]
/// signs any validator fast-pay vote.
pub(crate) struct PaymentGuardJournalSink<'a> {
    guards: &'a mut PaymentGuards,
    data_dir: &'a Path,
}

impl<'a> PaymentGuardJournalSink<'a> {
    pub(crate) fn new(guards: &'a mut PaymentGuards, data_dir: &'a Path) -> Self {
        Self { guards, data_dir }
    }
}

impl DurableGuardSink for PaymentGuardJournalSink<'_> {
    type Error = io::Error;

    fn append_and_fsync(&mut self, encoded_entry: &[u8]) -> Result<(), Self::Error> {
        self.guards
            .append_raw_entry_and_fsync(self.data_dir, encoded_entry)
    }
}

/// Compares what `reserves` says a seal's operations start from with what `ledger` holds.
pub(crate) fn check_reserves(
    reserves: &xcr_p2p::SealReserves,
    ledger: &PersistentLedger,
) -> ReserveCheck {
    xcr_state_transition::fast_pay::check_reserves(reserves, ledger)
}

/// Drops payment votes that have been applied, can no longer be applied, or have expired past
/// `expires_epoch + COMMITTEE_HISTORY_EPOCHS` (`11 HIGH-05`, `DA-C3 F-02`), returning `true` iff
/// at least one entry was pruned.
#[allow(clippy::too_many_arguments)]
fn release_applied_payment_votes(
    chain: &ChainDomain,
    ledger: &PersistentLedger,
    active_epoch: EpochId,
    locked: &mut BTreeMap<(Address, u64), LockedPayment>,
    locked_order: &mut VecDeque<(Address, u64)>,
    locked_slot_hashes: &mut BTreeMap<(Address, u64), LockedSlotMeta>,
    equivocation: &mut BTreeMap<(Address, u64), Hash32>,
    adopted_at: &mut BTreeMap<(Address, u64), Instant>,
) -> bool {
    let before_locked = locked.len();
    let before_hashes = locked_slot_hashes.len();
    let before_equiv = equivocation.len();
    let grace = xcr_epoch_kernel::node_consensus_rules::COMMITTEE_HISTORY_EPOCHS as u64;
    let superseded: Vec<((Address, u64), Hash32)> = locked
        .iter()
        .filter(|((addr, _), payment)| {
            let expired = payment
                .tx
                .expires_epoch()
                .is_some_and(|exp| exp.0.saturating_add(grace) < active_epoch.0);
            expired
                || xcr_state_transition::fast_pay::locked_payment_superseded(
                    chain,
                    ledger,
                    addr,
                    &payment.tx,
                )
        })
        .map(|(slot, payment)| (*slot, payment.tx.id))
        .collect();
    for (slot, tx_id) in superseded {
        locked.remove(&slot);
        if locked_slot_hashes.get(&slot).map(|m| m.tx_id) == Some(tx_id) {
            locked_slot_hashes.remove(&slot);
        }
        if equivocation.get(&slot) == Some(&tx_id) {
            equivocation.remove(&slot);
        }
    }
    // [RC-CORE-2-04]: Evaluate expiry AND compact supersession predicates (`min_stealth_amount`,
    // `signer_pk` vs `ledger.key_records`) for ALL `locked_slot_hashes` entries — including
    // payload-evicted entries with `expires_epoch == None` — without dropping locks across
    // non-rotating `Archive`/`Revive` or evicted `key_bundles`.
    let superseded_hash_slots: Vec<((Address, u64), Hash32)> = locked_slot_hashes
        .iter()
        .filter(|&(&(addr, _), meta)| {
            let expired = meta
                .expires_epoch
                .is_some_and(|exp| exp.0.saturating_add(grace) < active_epoch.0);
            let stealth_shrunk = meta.min_stealth_amount.is_some_and(|min_amt| {
                ledger
                    .stealth_utxos
                    .get(&addr)
                    .is_some_and(|live| *live < min_amt)
            });
            let key_rotated = meta.signer_pk.is_some_and(|signer_pk| {
                ledger
                    .key_records
                    .get(&addr)
                    .is_some_and(|rec| rec.active_pubkey != signer_pk)
            });
            expired || stealth_shrunk || key_rotated
        })
        .map(|(&slot, meta)| (slot, meta.tx_id))
        .collect();
    for (slot, tx_id) in superseded_hash_slots {
        locked.remove(&slot);
        locked_slot_hashes.remove(&slot);
        if equivocation.get(&slot) == Some(&tx_id) {
            equivocation.remove(&slot);
        }
    }
    locked.retain(|(addr, number), payment| {
        !xcr_state_transition::fast_pay::payment_slot_is_spent(
            ledger,
            addr,
            *number,
            &payment.tx.id,
        )
    });
    locked_slot_hashes.retain(|(addr, number), meta| {
        !xcr_state_transition::fast_pay::payment_slot_is_spent(ledger, addr, *number, &meta.tx_id)
    });
    equivocation.retain(|(addr, number), tx_id| {
        !xcr_state_transition::fast_pay::payment_slot_is_spent(ledger, addr, *number, tx_id)
    });
    if locked.is_empty() {
        locked_order.clear();
    } else if locked.len() < before_locked {
        locked_order.retain(|slot| locked.contains_key(slot));
    }
    adopted_at.retain(|slot, _| locked.contains_key(slot));
    locked.len() != before_locked
        || locked_slot_hashes.len() != before_hashes
        || equivocation.len() != before_equiv
}

impl NodeState {
    /// Notes a payment this validator is about to vote for. The vote is signed only after
    /// [`Self::save_payment_guards`] has put the note on disk.
    #[allow(dead_code)]
    pub(super) fn remember_locked_payment(
        &mut self,
        tx: &Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: &[u8],
    ) {
        let signer_pk = xcr_state_transition::fast_pay::SenderKey::of(tx, &self.durability.ledger)
            .map(|k| k.public_key);
        self.settlement.payment_guards.lock_with_signer(
            LockedPayment {
                tx: tx.clone(),
                value_commitment,
                bulletproof_672: bulletproof_672.to_vec(),
            },
            signer_pk,
        );
        self.tidy_locked_payments_if_needed();
    }

    /// Drops applied payment votes from memory driven by total slot-lock count and append counter
    /// (`RC-CORE-2-03`), ensuring intra-epoch tidying keeps firing even after `locked.len()` hits
    /// `MAX_LOCKED_PAYMENT_PAYLOADS` (`4,096`).
    pub(super) fn tidy_locked_payments_if_needed(&mut self) {
        let interval = self
            .settlement
            .payment_guards
            .max_locked_payloads()
            .clamp(1, TIDY_LOCKED_AT);
        let threshold = self.settlement.payment_guards.tidy_at.max(interval);
        if self.settlement.payment_guards.inserts_since_tidy >= interval
            || self.settlement.payment_guards.locked_slot_hashes.len() >= threshold
        {
            self.forget_applied_payment_votes();
            self.settlement.payment_guards.inserts_since_tidy = 0;
            self.settlement.payment_guards.tidy_at = self
                .settlement
                .payment_guards
                .locked_slot_hashes
                .len()
                .saturating_add(interval)
                .min(
                    self.settlement
                        .payment_guards
                        .max_equivocation_slot_hashes(),
                );
            #[cfg(test)]
            {
                self.settlement.payment_guards.tidy_runs =
                    self.settlement.payment_guards.tidy_runs.saturating_add(1);
            }
        }
    }

    /// Puts this validator's guards on disk. Called before any payment vote is signed and
    /// before any seal vote is sent; if it fails, the vote must not go out.
    pub(super) fn save_payment_guards(&mut self) -> io::Result<()> {
        self.settlement
            .payment_guards
            .save(&self.config.cfg.data_dir)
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
    pub(super) fn forget_applied_payment_votes(&mut self) -> bool {
        let pruned = release_applied_payment_votes(
            &self.config.chain,
            &self.durability.ledger,
            self.consensus.active_epoch,
            &mut self.settlement.payment_guards.locked,
            &mut self.settlement.payment_guards.locked_order,
            &mut self.settlement.payment_guards.locked_slot_hashes,
            &mut self.settlement.non_equivocation_locks,
            &mut self.settlement.payment_guards.adopted_at,
        );
        if pruned {
            self.settlement.payment_guards.journal_dirty = true;
        }
        pruned
    }

    /// Forgets the votes that no longer bind (payments applied or overtaken, and Accounts or
    /// stealth outputs frozen in an epoch that has been sealed) and rewrites `payment_guards.bin`
    /// ONLY when entries were actually pruned, frozen reserves changed, or journal compaction is
    /// due (`DA-C3 F-02`, eliminating redundant synchronous 60-second `fsync` rewrites when clean).
    pub(super) fn prune_payment_guards(&mut self) {
        let pruned = self.forget_applied_payment_votes();
        let cleared_frozen =
            if self.settlement.payment_guards.frozen_epoch != self.consensus.active_epoch {
                let had_frozen = !self.settlement.payment_guards.frozen.is_empty()
                    || !self.settlement.payment_guards.frozen_stealth.is_empty();
                self.settlement.payment_guards.frozen.clear();
                self.settlement.payment_guards.frozen_stealth.clear();
                self.settlement.payment_guards.frozen_epoch = self.consensus.active_epoch;
                if had_frozen {
                    self.settlement.payment_guards.journal_dirty = true;
                }
                had_frozen
            } else {
                false
            };
        if !pruned && !cleared_frozen && !self.settlement.payment_guards.needs_compaction_rewrite()
        {
            return;
        }
        if let Err(e) = self
            .settlement
            .payment_guards
            .rewrite(&self.config.cfg.data_dir)
        {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "guards",
                &format!("could not save this validator's payment votes ({e})"),
            );
        }
    }

    /// Restores, after a restart, the votes this validator is bound by (both full-payload locks
    /// and compact equivocation slot hashes, `DA-C3 F-02`, `RC-CORE-2-04`).
    pub(super) fn restore_payment_guards(&mut self) {
        let mut backfilled_signers: Vec<((Address, u64), PublicKey)> = Vec::new();
        for (slot, payment) in &self.settlement.payment_guards.locked {
            self.settlement
                .non_equivocation_locks
                .entry(*slot)
                .or_insert(payment.tx.id);
            if self
                .settlement
                .payment_guards
                .locked_slot_hashes
                .get(slot)
                .is_some_and(|m| m.signer_pk.is_none())
                && matches!(
                    &payment.tx.kind,
                    TransactionKind::FastTransfer { .. }
                        | TransactionKind::BatchFastTransfer { .. }
                )
                && let Some(key) = xcr_state_transition::fast_pay::SenderKey::of(
                    &payment.tx,
                    &self.durability.ledger,
                )
                && check_fast_transfer_signature(&self.config.chain, &payment.tx, &key).is_ok()
            {
                backfilled_signers.push((*slot, key.public_key));
            }
        }
        for (slot, pk) in backfilled_signers {
            if let Some(meta) = self
                .settlement
                .payment_guards
                .locked_slot_hashes
                .get_mut(&slot)
            {
                meta.signer_pk = Some(pk);
            }
        }
        for (slot, meta) in &self.settlement.payment_guards.locked_slot_hashes {
            self.settlement
                .non_equivocation_locks
                .entry(*slot)
                .or_insert(meta.tx_id);
        }
        // [RC-CORE-2B-04]: Prune applied/superseded payloads BEFORE enforcing the payload cap so
        // pre-restart rotated/applied full payloads are dropped first, then evict any excess
        // surviving payloads (now carrying backfilled `signer_pk` in `locked_slot_hashes`), and
        // persist once via `prune_payment_guards()`.
        let _ = self.forget_applied_payment_votes();
        self.settlement.payment_guards.enforce_locked_payload_cap();
        self.prune_payment_guards();
    }

    /// A payment of `account` numbered `from_number` or later that this validator has voted
    /// for, or holds a lock for, and has not seen applied.
    pub(super) fn unapplied_payment_vote(
        &self,
        account: Address,
        from_number: u64,
    ) -> Option<(u64, Hash32)> {
        xcr_state_transition::fast_pay::unapplied_payment_vote(
            &self.durability.ledger,
            &self.settlement.non_equivocation_locks,
            account,
            from_number,
        )
    }

    /// A `DirectStealthTransfer` spending `stealth_addr` that this validator has voted for, or
    /// holds a lock for, and has not yet seen applied (`IFR-10`, rule 1).
    pub(super) fn unapplied_stealth_payment_vote(&self, stealth_addr: Address) -> Option<Hash32> {
        xcr_state_transition::fast_pay::unapplied_stealth_payment_vote_with(
            &self.durability.ledger,
            &self.settlement.non_equivocation_locks,
            |slot| self.settlement.payment_guards.locked_tx_id(slot),
            stealth_addr,
        )
    }

    /// The first Account or stealth output among `reserves` that this validator must not let a
    /// seal reserve yet: it has voted for a fast-path payment from it that may still be certified
    /// (rule 1).
    pub(super) fn reserve_blocked_by_payment(
        &self,
        reserves: &xcr_p2p::SealReserves,
    ) -> Option<(Address, u64)> {
        xcr_state_transition::fast_pay::reserve_blocked_by_payment_with(
            &self.durability.ledger,
            reserves,
            &self.settlement.non_equivocation_locks,
            |slot| self.settlement.payment_guards.locked_tx_id(slot),
        )
    }

    /// Records that this validator is voting for a seal that reserves `accounts` and `stealth`
    /// outputs, so that it votes for none of their fast-path payments until the epoch is sealed
    /// (rule 2), and puts that on disk. The seal vote is sent only if this succeeds.
    pub(super) fn freeze_reserved_inputs(
        &mut self,
        accounts: impl IntoIterator<Item = Address>,
        stealth: impl IntoIterator<Item = Address>,
    ) -> io::Result<()> {
        self.settlement.payment_guards.freeze_reserves(
            self.consensus.active_epoch,
            accounts,
            stealth,
        );
        self.save_payment_guards()
    }

    /// Takes up a payment this validator voted for and whose sender never finished: asks the
    /// committee for its votes, as the node the sender first asked would have. If the payment
    /// is certified it is applied like any other and stops holding the Account back.
    pub(super) fn adopt_unfinished_payment(&mut self, account: Address, number: u64) {
        let slot = (account, number);
        let now = Instant::now();
        if self
            .settlement
            .payment_guards
            .adopted_at
            .get(&slot)
            .is_some_and(|at| now.saturating_duration_since(*at) < ADOPT_EVERY)
        {
            return;
        }
        let Some(payment) = self.settlement.payment_guards.locked.get(&slot).cloned() else {
            return;
        };
        if self
            .durability
            .ledger
            .finalized_txs
            .contains(&payment.tx.id)
            || self
                .settlement
                .pending_votes
                .values()
                .any(|pending| pending.tx.id == payment.tx.id)
        {
            return;
        }
        let (is_member, votes_epoch) = {
            let Some(committee) = &self.consensus.committee else {
                return;
            };
            (
                committee.get_member(&self.identity.local_address).is_some(),
                committee.epoch,
            )
        };
        self.settlement.payment_guards.adopted_at.insert(slot, now);
        let request_id = self.settlement.next_vote_req_id;
        self.settlement.next_vote_req_id += 1;
        if is_member {
            // [LO-09]: Route through bounded `push_vote_queue` instead of raw `vote_queue.push`.
            let _ = self.push_vote_queue(
                QueuedVote {
                    reply_to: None,
                    request_id,
                    tx_id: payment.tx.id,
                },
                now,
            );
        }
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            None,
            &payment.to_message(request_id),
        );
        self.settlement.pending_votes.insert(
            request_id,
            PendingQuorumRequest {
                client_addr: NO_CLIENT,
                tx: payment.tx,
                value_commitment: payment.value_commitment,
                bulletproof_672: payment.bulletproof_672,
                votes: Vec::new(),
                signed_weight: 0,
                votes_epoch,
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
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let wanted: BTreeSet<Address> = one_time_addresses.into_iter().take(64).collect();
        let replies: Vec<P2pMessage> = self
            .settlement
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
            if !self.peers.p2p_request_budget.allow_response_bytes(
                src,
                reply.encoded_size_hint(),
                false,
                now,
            ) {
                break;
            }
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                reply,
            );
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
            .settlement
            .last_reserve_request
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(200))
        {
            return;
        }
        self.settlement.last_reserve_request = Some(now);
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
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer,
                        request,
                    );
                }
                None => broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    request,
                ),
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
            tx: Transaction::new(
                tx_signing_digest(&crate::test_chain(), &kind),
                kind,
                vec![seed; 64],
            ),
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
            tx: Transaction::new(tx_id, kind, vec![0x77; 65]),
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
                ..xcr_p2p::SealReserves::default()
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
            tx: Transaction::new(id, kind, vec![out_seed; 64]),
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

        let signed = Amount::from_credits(5).unwrap();
        let extra = Amount::from_credits(1).unwrap();
        let reduced = Amount::from_credits(4).unwrap();
        let credited = Address::from_bytes([0x11; 32]);
        let exact = Address::from_bytes([0x22; 32]);
        let pending = Address::from_bytes([0x33; 32]);
        let spent = Address::from_bytes([0x44; 32]);
        let shrunk = Address::from_bytes([0x55; 32]);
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
                WalRecord::KeepStealthRemainder {
                    one_time_address: shrunk,
                    amount: reduced,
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
        assert_eq!(ledger.stealth_utxos.get(&shrunk).copied(), Some(reduced));
        assert!(!ledger.stealth_utxos.contains_key(&pending));
        assert!(!ledger.stealth_utxos.contains_key(&spent));

        let credited_vote = direct_locked(credited, signed, 0x71);
        let exact_vote = direct_locked(exact, signed, 0x72);
        let pending_vote = direct_locked(pending, signed, 0x73);
        let spent_vote = direct_locked(spent, signed, 0x74);
        let shrunk_vote = direct_locked(shrunk, signed, 0x75);
        let account_vote = payment(1, 5);
        let mut guards = PaymentGuards::default();
        let mut equivocation = BTreeMap::new();
        for vote in [
            credited_vote.clone(),
            exact_vote.clone(),
            pending_vote.clone(),
            spent_vote.clone(),
            shrunk_vote.clone(),
            account_vote.clone(),
        ] {
            let slot = vote.slot().unwrap();
            equivocation.insert(slot, vote.tx.id);
            guards.adopted_at.insert(slot, Instant::now());
            guards.lock(vote);
        }

        let replacement = direct_locked(shrunk, reduced, 0x99);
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

        let _ = release_applied_payment_votes(
            &chain,
            &ledger,
            EpochId(1),
            &mut guards.locked,
            &mut guards.locked_order,
            &mut guards.locked_slot_hashes,
            &mut equivocation,
            &mut guards.adopted_at,
        );

        // Under C-22 commutative residual, a live balance `live >= signed` keeps the lock so the
        // in-flight spend of `signed` cannot be equivocated while the residual stays intact.
        assert!(guards.has_locked_stealth(&credited));
        assert_eq!(equivocation.get(&(credited, 0)), Some(&credited_vote.tx.id));

        // When the live output drops strictly below `signed` (`reduced < signed`), the spend can
        // no longer apply, so its lock MUST drop cleanly.
        assert!(!guards.has_locked_stealth(&shrunk));
        assert!(!equivocation.contains_key(&(shrunk, 0)));
        assert!(!guards.adopted_at.contains_key(&(shrunk, 0)));
        assert_eq!(
            guards.blocked_stealth_reserve(&xcr_p2p::SealReserves {
                account_nonce_pins: Vec::new(),
                stealth: vec![(shrunk, reduced)],
                ..xcr_p2p::SealReserves::default()
            }),
            None
        );
        assert!(
            !matches!(
                judge(&mut equivocation),
                Err(PaymentRejection::EquivocationLock)
            ),
            "a replacement spend of the shrunk output is no longer refused"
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
