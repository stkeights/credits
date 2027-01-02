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

//! **Post-quantum private proof of reserves.** A shop or exchange that holds XCR for its customers
//! shows it holds at least what it owes them, without showing any customer's balance or who they
//! are.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Pure `xcrreserves1_` / `xcrreserve1_` wire framing, customer tags,
//!   custodian IDs, and report challenges now delegate to `xcr-protocol`
//!   (`xcr_wire_protocol::cold_sign_wire`), while local STARK proving/verification, ownership
//!   signing, and CSV parsing remain here.
//!
//! A V3 report ([`ReservesReport`], `xcrreserves1_...`) is 100% curve-free and constant-size with
//! respect to customer count:
//!
//! - **What it owes.** Each customer's salted tag, 120-bit balance (`< 2^120`), and salt commit
//!   inside a quantum-binding `RPO-256` Merkle-sum tree
//!   ([`xcr_stark_circuits::pq_reserves::PqCustomerTreeV3`]). Every internal node binds its child
//!   digests together with their non-negative 120-bit subtree sums so no branch can carry a
//!   negative debt to cancel a real customer balance.
//! - **What it holds.** A list of public accounts, each with a hybrid post-quantum ownership proof
//!   (`xcrown1_`) signed over [`ReservesReport::challenge`], which binds the report label,
//!   timestamp, `PqCustomerTreeV3` root, entry count, and claimed asset total so a proof cannot be
//!   lifted from another report. Their live balances are on chain for anyone to read.
//! - **Solvency proof.** A zero-knowledge Goldilocks STARK
//!   ([`xcr_stark_circuits::pq_reserves::PqSolvencyProofV3`], defaulting to PQ-128 suite `0x02`
//!   SHA3-384) proves directly against the signed `customer_tree_root` and report `epoch` that
//!   `0 <= total_liabilities <= asset_total < 2^120` without revealing the total owed. Legacy V2
//!   60-bit (`PqSolvencyProof`) reports remain readable and verifiable for backwards compatibility.
//!
//! Each customer gets an entry ([`ReservesEntry`], `xcrreserve1_...`) carrying their `RPO-256`
//! Merkle-sum sibling path so they can check their own balance against the signed report root.
//!
//! Anyone can run [`verify_reserves`] or [`verify_reserves_at_epoch`]; a customer also runs
//! [`check_entry`]. Neither needs anything from the shop beyond the report, plus a node to read
//! the accounts' balances.

use std::fmt;

use xcr_consensus::MAINNET_GENESIS_UNIX;
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_stark::field::Fp;
use xcr_stark::rpo::Digest;
pub use xcr_stark::{PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1};
use xcr_stark_circuits::pool::{MAX_NOTE_VALUE, digest_bytes, digest_from_bytes};
pub use xcr_stark_circuits::pq_reserves::{
    MAX_CUSTOMER_TREE_DEPTH, MAX_SOLVENCY_VALUE, PQ_CUSTOMER_SUM_SIBLING_V3_BYTES,
    PqCustomerReserveEntryV3, PqCustomerSumSiblingV3, PqCustomerTreeV3, PqSolvencyProofV3,
    PqSolvencyStatementV3,
};
use xcr_stark_circuits::pq_reserves::{
    build_pq_customer_tree_v3, prove_solvency_v3, prove_solvency_v3_pq128, verify_pq_solvency,
    verify_pq_solvency_pq128, verify_solvency_v3, verify_solvency_v3_pq128,
};
use xcr_stark_circuits::{PqCustomerReserveEntry, PqCustomerSumSibling, PqSolvencyProof};
use xcr_wire_protocol::cold_sign_wire::{
    self as wire, RESERVES_ORDER_DOMAIN, RESERVES_PQ_SALT_DOMAIN, RESERVES_SALT_DOMAIN,
    RESERVES_SURPLUS_SEED_DOMAIN, reserves_custodian_id, reserves_customer_tag,
    reserves_report_challenge,
};

pub use xcr_wire_protocol::cold_sign_wire::{
    MAX_CUSTOMER_ID_BYTES, MAX_RESERVES_ADDRESSES, MAX_RESERVES_LABEL_BYTES, MAX_RESERVES_LEAVES,
    MAX_RESERVES_TREE_DEPTH, RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX,
};

#[cfg(test)]
use crate::hex::hex_decode;
use crate::hex::hex_encode;
use crate::ownership::{prove_account_ownership, verify_ownership};

const GOLDILOCKS_63BIT_MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;
const PQ_SOLVENCY_V2_TRACE_WIDTH: usize = 20;
const PQ_SOLVENCY_V3_TRACE_WIDTH: usize = 32;
const EPOCH_DURATION_SECS: u64 = 60;

/// Why a report can't be built, read or trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReservesError {
    /// The text isn't a report or entry, or is damaged.
    Malformed,
    /// A limit was exceeded or an input is unusable; the text says which.
    Invalid(String),
    /// The shop holds less than it owes, so no proof is possible.
    Short { assets: Amount, liabilities: Amount },
    /// A customer's balance proof doesn't check out.
    BadLiabilityProof(usize),
    /// An account's ownership proof doesn't check out.
    BadOwnershipProof(Address),
    /// An account now holds less than the report counted for it.
    BalanceMoved {
        address: Address,
        counted: Amount,
        now: Amount,
    },
    /// The balance of an account couldn't be read.
    Lookup(String),
    /// The proof that assets cover liabilities doesn't check out.
    BadSurplusProof,
    /// The entry isn't for this report.
    EntryForAnotherReport,
    /// The entry's leaf isn't in the report as the entry says.
    EntryNotIncluded,
    /// The entry opens a leaf made for a different customer id.
    EntryForAnotherCustomer,
    /// The entry's balance is less than the customer says they are owed.
    EntryBalanceTooLow { counted: Amount, expected: Amount },
    /// Two leaves carry the same customer tag.
    DuplicateEntry(usize),
}

impl fmt::Display for ReservesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("That isn't a reserves report or entry, or it's damaged."),
            Self::Invalid(m) => f.write_str(m),
            Self::Short {
                assets,
                liabilities,
            } => write!(
                f,
                "The pockets hold {} but customers are owed {}, so there's nothing to prove.",
                assets.format_display(),
                liabilities.format_display()
            ),
            Self::BadLiabilityProof(i) => write!(
                f,
                "Customer entry {} has a broken balance proof. Don't trust this report.",
                i + 1
            ),
            Self::BadOwnershipProof(a) => write!(
                f,
                "The ownership proof for {} doesn't check out. Don't trust this report.",
                a.short_hex()
            ),
            Self::BalanceMoved {
                address,
                counted,
                now,
            } => write!(
                f,
                "{} held {} when the report was made but holds {} now. Ask for a fresh report.",
                address.short_hex(),
                counted.format_display(),
                now.format_display()
            ),
            Self::Lookup(m) => write!(f, "Couldn't read a pocket's balance: {m}"),
            Self::BadSurplusProof => f.write_str(
                "The proof that the pockets cover what customers are owed doesn't check out. Don't trust this report.",
            ),
            Self::EntryForAnotherReport => {
                f.write_str("That entry is for a different report from this shop.")
            }
            Self::EntryNotIncluded => f.write_str(
                "Your balance isn't in this report as your entry says. Contact the shop, and don't rely on this report.",
            ),
            Self::EntryForAnotherCustomer => f.write_str(
                "That entry was made for a different customer id, not yours. Contact the shop, and don't rely on this report.",
            ),
            Self::EntryBalanceTooLow { counted, expected } => write!(
                f,
                "The report counts {} for you but you expected at least {}. Contact the shop, and don't rely on this report.",
                counted.format_display(),
                expected.format_display()
            ),
            Self::DuplicateEntry(i) => write!(
                f,
                "Customer entry {} appears twice in the report. Don't trust this report.",
                i + 1
            ),
        }
    }
}

impl std::error::Error for ReservesError {}

/// One customer's balance, as the shop's books have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Liability {
    pub customer_id: String,
    pub balance: Amount,
}

/// An account counted as assets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetClaim {
    pub address: Address,
    /// Its balance when the report was made.
    pub balance: Amount,
    /// `xcrown1_` proof over [`ReservesReport::challenge`].
    pub ownership_proof: String,
}

/// A pure post-quantum proof-of-reserves report, safe to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesReport {
    pub label: String,
    pub as_of_unix: u64,
    /// Total leaves committed in the `RPO-256` Merkle-sum tree (customers plus padding; `u64`
    /// supporting `1,000,000,000+` accounts up to [`MAX_RESERVES_LEAVES`], `[H-01]`).
    pub entry_count: u64,
    pub assets: Vec<AssetClaim>,
    /// Canonical `PqSolvencyProofV3::to_bytes()` (defaulting to PQ-128 suite `0x02`) proving
    /// `0 <= total_liabilities <= assets < 2^120` directly against the signed `PqCustomerTreeV3`
    /// root and report epoch. Legacy 60-bit `PqSolvencyProof` bytes remain accepted on verify.
    pub surplus_proof: Vec<u8>,
}

/// Decoded post-quantum solvency STARK payload inside a [`ReservesReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedSolvencyProof {
    /// Current 120-bit V3 solvency proof (`PqSolvencyAirV3`, suite `0x01` or PQ-128 suite `0x02`).
    V3(Box<PqSolvencyProofV3>),
    /// Legacy 60-bit V2 solvency proof (`PqSolvencyAir`), retained for backwards-compatible
    /// verification of previously issued reports.
    LegacyV2(Box<PqSolvencyProof>),
}

impl ParsedSolvencyProof {
    pub fn customer_tree_root(&self) -> Digest {
        match self {
            Self::V3(p) => p.statement.customer_tree_root,
            Self::LegacyV2(p) => p.statement.customer_tree_root,
        }
    }

    pub fn epoch(&self) -> u64 {
        match self {
            Self::V3(p) => p.statement.epoch,
            Self::LegacyV2(p) => p.statement.epoch,
        }
    }

    pub fn suite_id(&self) -> u8 {
        match self {
            Self::V3(p) => p.suite_id(),
            Self::LegacyV2(p) => p.suite_id(),
        }
    }

    pub fn is_legacy_v2(&self) -> bool {
        matches!(self, Self::LegacyV2(_))
    }
}

/// What a valid report shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesSummary {
    pub label: String,
    pub as_of_unix: u64,
    /// Leaves in the report: customers plus any padding the shop added to hide the count.
    pub entries: usize,
    /// What the accounts held when the report was made.
    pub asset_total: Amount,
    /// What they hold now, as the node reported.
    pub asset_total_now: Amount,
    pub addresses: Vec<Address>,
    /// The quantum-binding `RPO-256` Merkle-sum customer liability root.
    pub liabilities_root: Hash32,
    /// Chain epoch committed inside the verified STARK solvency statement.
    pub epoch: u64,
    /// Active STARK proof suite (`0x01` SHA-256 or `0x02` PQ-128 SHA3-384).
    pub proof_suite_id: u8,
    /// `true` if verified via the legacy 60-bit V2 solvency circuit rather than 120-bit V3.
    pub is_legacy_v2: bool,
}

/// Opens one customer's leaf in the post-quantum `RPO-256` Merkle-sum tree. Hand it to that
/// customer only.
#[derive(Clone, PartialEq, Eq)]
pub struct ReservesEntry {
    pub label: String,
    pub as_of_unix: u64,
    pub index: u64,
    pub customer_id: String,
    pub salt: [u8; 16],
    pub balance: Amount,
    pub siblings: Vec<PqCustomerSumSiblingV3>,
}

impl fmt::Debug for ReservesEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservesEntry")
            .field("label", &self.label)
            .field("as_of_unix", &self.as_of_unix)
            .field("index", &self.index)
            .field("customer_id", &"[redacted]")
            .field("salt", &"[redacted]")
            .field("balance", &"[redacted]")
            .field("siblings", &"[redacted]")
            .finish()
    }
}

impl Drop for ReservesEntry {
    fn drop(&mut self) {
        let mut id_bytes = std::mem::take(&mut self.customer_id).into_bytes();
        xcr_secrets::wipe_vec(&mut id_bytes);
        xcr_secrets::wipe_bytes(&mut self.salt);
        self.balance = Amount::ZERO;
        for sib in &mut self.siblings {
            xcr_crypto::zeroize_slice(&mut sib.hash);
            xcr_crypto::zeroize_slice(std::slice::from_mut(&mut sib.sum_bits));
        }
        self.siblings.clear();
    }
}

/// The liability half of a report, before the accounts sign it.
#[derive(Clone)]
pub struct LiabilitySet {
    pub label: String,
    pub as_of_unix: u64,
    /// Total leaves committed in the `RPO-256` Merkle-sum tree (customers plus padding).
    pub entry_count: u64,
    /// One per real customer, in the order the shop listed them.
    pub entries: Vec<ReservesEntry>,
    pub total: Amount,
    tree: PqCustomerTreeV3,
}

impl fmt::Debug for LiabilitySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiabilitySet")
            .field("label", &self.label)
            .field("as_of_unix", &self.as_of_unix)
            .field("entry_count", &self.entry_count)
            .field("entries", &self.entries.len())
            .field("total", &"[redacted]")
            .finish()
    }
}

impl Drop for LiabilitySet {
    fn drop(&mut self) {
        self.total = Amount::ZERO;
    }
}

fn check_label(label: &str) -> Result<&str, ReservesError> {
    let l = label.trim();
    if l.is_empty() || l.len() > MAX_RESERVES_LABEL_BYTES || l.contains(['\n', '\r']) {
        return Err(ReservesError::Invalid(format!(
            "Give the report a name of 1 to {MAX_RESERVES_LABEL_BYTES} characters on one line."
        )));
    }
    Ok(l)
}

/// Maps a 256-bit `customer_tag` into 4 canonical 63-bit Goldilocks limbs (`252` bits, strictly
/// below `P = 2^64 - 2^32 + 1`), avoiding the reserved all-zero internal padding tag.
fn pq_canonical_digest(bytes: &[u8; 32]) -> Digest {
    let mut out = [Fp::ZERO; 4];
    for (slot, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
        let value = u64::from_le_bytes(*chunk) & GOLDILOCKS_63BIT_MASK;
        out[slot] = Fp::new(value);
    }
    if out == [Fp::ZERO; 4] {
        out[0] = Fp::new(1);
    }
    out
}

/// Derives 3 canonical 63-bit Goldilocks salt elements (`189` bits) from the 16-byte customer salt.
fn pq_salt_fp(salt: &[u8; 16]) -> [Fp; 3] {
    let mut digest = domain_hash(RESERVES_PQ_SALT_DOMAIN, &[salt]);
    let chunks = digest.0.as_chunks::<8>().0;
    let out = [
        Fp::new(u64::from_le_bytes(chunks[0]) & GOLDILOCKS_63BIT_MASK),
        Fp::new(u64::from_le_bytes(chunks[1]) & GOLDILOCKS_63BIT_MASK),
        Fp::new(u64::from_le_bytes(chunks[2]) & GOLDILOCKS_63BIT_MASK),
    ];
    xcr_secrets::wipe_bytes(&mut digest.0);
    out
}

fn expected_tree_depth(entry_count: u64) -> usize {
    entry_count
        .max(2)
        .checked_next_power_of_two()
        .map(|p| p.trailing_zeros() as usize)
        .unwrap_or(64)
}

/// Derives a deterministic chain epoch from a report timestamp when the caller uses the
/// 4-argument [`ReservesReport::build`] convenience wrapper instead of passing an explicit live
/// finalized epoch to [`ReservesReport::build_at_epoch`].
pub const fn default_reserves_epoch(as_of_unix: u64) -> u64 {
    if as_of_unix >= MAINNET_GENESIS_UNIX {
        (as_of_unix - MAINNET_GENESIS_UNIX) / EPOCH_DURATION_SECS
    } else {
        as_of_unix / EPOCH_DURATION_SECS
    }
}

fn parse_solvency_proof(raw: &[u8]) -> Result<ParsedSolvencyProof, ReservesError> {
    let v3 = PqSolvencyProofV3::from_bytes(raw).ok_or(ReservesError::BadSurplusProof)?;
    if v3.statement.customer_tree_root == [Fp::ZERO; 4] {
        return Err(ReservesError::BadSurplusProof);
    }
    let trace_width = match &v3.stark_proof_384 {
        Some(p384) => p384.ood_trace.len(),
        None => v3.stark_proof.ood_trace.len(),
    };
    match trace_width {
        PQ_SOLVENCY_V3_TRACE_WIDTH => Ok(ParsedSolvencyProof::V3(Box::new(v3))),
        PQ_SOLVENCY_V2_TRACE_WIDTH => {
            let v2 = PqSolvencyProof::from_bytes(raw).ok_or(ReservesError::BadSurplusProof)?;
            if v2.statement.customer_tree_root == [Fp::ZERO; 4] {
                return Err(ReservesError::BadSurplusProof);
            }
            Ok(ParsedSolvencyProof::LegacyV2(Box::new(v2)))
        }
        _ => Err(ReservesError::BadSurplusProof),
    }
}

impl LiabilitySet {
    /// Total leaves committed in the Merkle-sum tree (customers plus padding).
    pub fn entry_count(&self) -> usize {
        usize::try_from(self.entry_count).unwrap_or(usize::MAX)
    }

    /// Exact 64-bit count of leaves committed in the Merkle-sum tree (`[H-01]`).
    #[inline]
    pub const fn entry_count_u64(&self) -> u64 {
        self.entry_count
    }

    /// The V3 `RPO-256` Merkle-sum root committing all customer entries and their 120-bit total balance.
    pub fn pq_customer_tree_root(&self) -> [u8; 32] {
        digest_bytes(&self.tree.root)
    }

    /// Returns the raw V3 post-quantum Merkle-sum opening for customer `customer_index`
    /// (matching `self.entries[customer_index]`), verifiable against
    /// [`ReservesReport::pq_customer_tree_root`].
    pub fn pq_entry_for_customer(&self, customer_index: usize) -> Option<PqCustomerReserveEntryV3> {
        let entry = self.entries.get(customer_index)?;
        Some(PqCustomerReserveEntryV3 {
            leaf_index: entry.index,
            customer_tag: pq_canonical_digest(&entry.tag().0),
            balance_bits: entry.balance.bits(),
            salt: pq_salt_fp(&entry.salt),
            siblings: entry.siblings.clone(),
        })
    }
}

impl ReservesEntry {
    fn from_wire(w: wire::ReservesEntryWire) -> Result<Self, ReservesError> {
        let _ = check_label(&w.label).map_err(|_| ReservesError::Malformed)?;
        if w.balance.bits() > MAX_SOLVENCY_VALUE {
            return Err(ReservesError::Malformed);
        }
        let mut siblings = Vec::with_capacity(w.siblings.len());
        for sib in &w.siblings {
            if sib.sum_bits > MAX_SOLVENCY_VALUE {
                return Err(ReservesError::Malformed);
            }
            let hash = digest_from_bytes(&sib.hash_bytes).ok_or(ReservesError::Malformed)?;
            siblings.push(PqCustomerSumSiblingV3 {
                hash,
                sum_bits: sib.sum_bits,
            });
        }
        Ok(Self {
            label: w.label.clone(),
            as_of_unix: w.as_of_unix,
            index: w.index,
            customer_id: w.customer_id.clone(),
            salt: w.salt,
            balance: w.balance,
            siblings,
        })
    }

    fn to_wire(&self) -> wire::ReservesEntryWire {
        let siblings = self
            .siblings
            .iter()
            .take(MAX_RESERVES_TREE_DEPTH)
            .map(|sib| wire::ReservesSiblingWire {
                hash_bytes: digest_bytes(&sib.hash),
                sum_bits: sib.sum_bits,
            })
            .collect();
        wire::ReservesEntryWire {
            label: self.label.clone(),
            as_of_unix: self.as_of_unix,
            index: self.index,
            customer_id: self.customer_id.clone(),
            salt: self.salt,
            balance: self.balance,
            siblings,
        }
    }

    pub fn tag(&self) -> Hash32 {
        reserves_customer_tag(&self.label, self.as_of_unix, &self.salt, &self.customer_id)
    }

    pub fn to_code(&self) -> String {
        self.to_wire().to_code()
    }

    pub fn from_code(code: &str) -> Result<Self, ReservesError> {
        let wire_entry =
            wire::ReservesEntryWire::from_code(code).map_err(|_| ReservesError::Malformed)?;
        Self::from_wire(wire_entry)
    }
}

/// Hides every customer's balance and builds the 120-bit quantum-binding `RPO-256` Merkle-sum tree
/// (`PqCustomerTreeV3`). Leaves are shuffled so their order says nothing about the customers.
/// `pad_to` adds zero-balance leaves until there are at least that many, so the report doesn't
/// show exactly how many customers there are.
pub fn commit_liabilities(
    label: &str,
    as_of_unix: u64,
    liabilities: &[Liability],
    pad_to: usize,
    entropy: [u8; 32],
) -> Result<LiabilitySet, ReservesError> {
    let label = check_label(label)?.to_owned();
    let count = liabilities.len().max(pad_to);
    if liabilities.is_empty() {
        return Err(ReservesError::Invalid(
            "List at least one customer balance.".into(),
        ));
    }
    let count_u64 = u64::try_from(count).map_err(|_| {
        ReservesError::Invalid(format!(
            "A report can list at most {MAX_RESERVES_LEAVES} entries."
        ))
    })?;
    if count_u64 > MAX_RESERVES_LEAVES {
        return Err(ReservesError::Invalid(format!(
            "A report can list at most {MAX_RESERVES_LEAVES} entries."
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut total = Amount::ZERO;
    for l in liabilities {
        let id = l.customer_id.trim();
        if id.is_empty() || id.len() > MAX_CUSTOMER_ID_BYTES {
            return Err(ReservesError::Invalid(format!(
                "Customer ids must be 1 to {MAX_CUSTOMER_ID_BYTES} characters."
            )));
        }
        if !seen.insert(id) {
            return Err(ReservesError::Invalid(format!(
                "Customer {id} is listed twice. Add their balances together first."
            )));
        }
        if l.balance.bits() > MAX_SOLVENCY_VALUE {
            return Err(ReservesError::Invalid(
                "A customer balance is larger than a report can prove.".into(),
            ));
        }
        total = total
            .checked_add(l.balance)
            .filter(|t| t.bits() <= MAX_SOLVENCY_VALUE)
            .ok_or_else(|| ReservesError::Invalid("The balances add up to too much.".into()))?;
    }

    // A shuffled slot for each leaf: slot i holds input `order[i]` (inputs past the real
    // customers are padding).
    let mut order: Vec<(Hash32, usize)> = (0..count)
        .map(|i| {
            (
                domain_hash(
                    RESERVES_ORDER_DOMAIN,
                    &[&entropy, &(i as u64).to_le_bytes()],
                ),
                i,
            )
        })
        .collect();
    order.sort_unstable();

    struct RealSlot {
        slot: usize,
        customer_id: String,
        salt: [u8; 16],
        balance: Amount,
    }
    let mut pq_customers: Vec<(Digest, u128, [Fp; 3])> = Vec::with_capacity(count);
    let mut real_slots: Vec<Option<RealSlot>> = (0..liabilities.len()).map(|_| None).collect();
    for (slot, &(_, input)) in order.iter().enumerate() {
        let i = (input as u64).to_le_bytes();
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash(RESERVES_SALT_DOMAIN, &[&entropy, &i]).0[..16]);
        let (customer_id, balance) = match liabilities.get(input) {
            Some(l) => (l.customer_id.trim().to_owned(), l.balance),
            None => (format!("padding-{}", hex_encode(&salt)), Amount::ZERO),
        };
        let tag = reserves_customer_tag(&label, as_of_unix, &salt, &customer_id);
        pq_customers.push((
            pq_canonical_digest(&tag.0),
            balance.bits(),
            pq_salt_fp(&salt),
        ));
        if input < liabilities.len() {
            real_slots[input] = Some(RealSlot {
                slot,
                customer_id,
                salt,
                balance,
            });
        } else {
            xcr_secrets::wipe_bytes(&mut salt);
        }
    }

    let built = build_pq_customer_tree_v3(&pq_customers);
    for (_, bal, salt_fp) in &mut pq_customers {
        xcr_crypto::zeroize_slice(std::slice::from_mut(bal));
        xcr_crypto::zeroize_slice(salt_fp);
    }
    let (tree, pq_entries) =
        built.map_err(|_| ReservesError::Invalid("Couldn't build the liability tree.".into()))?;

    let mut entries = Vec::with_capacity(liabilities.len());
    for slot_data in real_slots {
        let Some(RealSlot {
            slot,
            customer_id,
            salt,
            balance,
        }) = slot_data
        else {
            return Err(ReservesError::Invalid(
                "Missing internal liability slot.".into(),
            ));
        };
        let pq_entry = &pq_entries[slot];
        debug_assert_eq!(pq_entry.leaf_index, slot as u64);
        entries.push(ReservesEntry {
            label: label.clone(),
            as_of_unix,
            index: slot as u64,
            customer_id,
            salt,
            balance,
            siblings: pq_entry.siblings.clone(),
        });
    }

    Ok(LiabilitySet {
        label,
        as_of_unix,
        entry_count: count_u64,
        entries,
        total,
        tree,
    })
}

impl ReservesReport {
    /// Total leaves committed in the `RPO-256` Merkle-sum tree (customers plus padding).
    pub fn entry_count(&self) -> usize {
        usize::try_from(self.entry_count).unwrap_or(usize::MAX)
    }

    /// Exact 64-bit count of leaves committed in the `RPO-256` Merkle-sum tree (`[H-01]`).
    #[inline]
    pub const fn entry_count_u64(&self) -> u64 {
        self.entry_count
    }

    /// Challenge text signed by every asset account's hybrid `xcrown1_` ownership proof: binds
    /// the report label, timestamp, `PqCustomerTree` root, entry count, and claimed asset total so
    /// neither half can be swapped or detached after signing.
    pub fn challenge(
        label: &str,
        as_of_unix: u64,
        pq_customer_tree_root: &[u8; 32],
        entry_count: u64,
        asset_total: Amount,
    ) -> String {
        reserves_report_challenge(
            label,
            as_of_unix,
            pq_customer_tree_root,
            entry_count,
            asset_total,
        )
    }

    /// Parses the 120-bit V3 post-quantum STARK solvency proof carried by this report.
    ///
    /// For reports that may carry a legacy 60-bit V2 proof, use [`Self::parsed_solvency_proof`].
    pub fn solvency_proof(&self) -> Result<PqSolvencyProofV3, ReservesError> {
        match parse_solvency_proof(&self.surplus_proof)? {
            ParsedSolvencyProof::V3(pq) => Ok(*pq),
            ParsedSolvencyProof::LegacyV2(_) => Err(ReservesError::BadSurplusProof),
        }
    }

    /// Parses either a current 120-bit V3 solvency proof or a legacy 60-bit V2 solvency proof.
    pub fn parsed_solvency_proof(&self) -> Result<ParsedSolvencyProof, ReservesError> {
        parse_solvency_proof(&self.surplus_proof)
    }

    /// Extracts the post-quantum `PqCustomerTree` root committed inside this report's solvency
    /// proof (V3 or legacy V2), if well-formed.
    pub fn pq_customer_tree_root(&self) -> Option<[u8; 32]> {
        let parsed = parse_solvency_proof(&self.surplus_proof).ok()?;
        Some(digest_bytes(&parsed.customer_tree_root()))
    }

    /// Returns the chain epoch committed inside this report's solvency proof, if well-formed.
    pub fn solvency_epoch(&self) -> Option<u64> {
        parse_solvency_proof(&self.surplus_proof)
            .ok()
            .map(|p| p.epoch())
    }

    /// Returns the STARK proof suite identifier (`0x01` SHA-256 or `0x02` PQ-128 SHA3-384), if
    /// well-formed.
    pub fn proof_suite_id(&self) -> Option<u8> {
        parse_solvency_proof(&self.surplus_proof)
            .ok()
            .map(|p| p.suite_id())
    }

    fn build_inner(
        chain: &ChainDomain,
        set: &LiabilitySet,
        wallets: &[([u8; 32], Amount)],
        epoch: u64,
        pq128: bool,
        entropy: [u8; 32],
    ) -> Result<Self, ReservesError> {
        if wallets.is_empty() || wallets.len() > MAX_RESERVES_ADDRESSES {
            return Err(ReservesError::Invalid(format!(
                "Count 1 to {MAX_RESERVES_ADDRESSES} pockets as assets."
            )));
        }
        if set.entry_count == 0 || set.entry_count > MAX_RESERVES_LEAVES {
            return Err(ReservesError::Malformed);
        }
        let mut asset_total = Amount::ZERO;
        for (_, b) in wallets {
            asset_total = asset_total
                .checked_add(*b)
                .filter(|t| t.bits() <= MAX_SOLVENCY_VALUE)
                .ok_or_else(|| ReservesError::Invalid("The pockets add up to too much.".into()))?;
        }
        if asset_total < set.total {
            return Err(ReservesError::Short {
                assets: asset_total,
                liabilities: set.total,
            });
        }

        let tree_root_bytes = digest_bytes(&set.tree.root);
        let mut pq_seed =
            domain_hash(RESERVES_SURPLUS_SEED_DOMAIN, &[&entropy, &tree_root_bytes]).0;
        let pq_res = if pq128 {
            prove_solvency_v3_pq128(
                &set.tree,
                asset_total.bits(),
                set.as_of_unix,
                epoch,
                reserves_custodian_id(&set.label),
                &pq_seed,
            )
        } else {
            prove_solvency_v3(
                &set.tree,
                asset_total.bits(),
                set.as_of_unix,
                epoch,
                reserves_custodian_id(&set.label),
                &pq_seed,
            )
        };
        xcr_secrets::wipe_bytes(&mut pq_seed);
        let pq_proof = pq_res.map_err(|_| ReservesError::BadSurplusProof)?;

        let pq_root_bytes = digest_bytes(&pq_proof.statement.customer_tree_root);
        let challenge = Self::challenge(
            &set.label,
            set.as_of_unix,
            &pq_root_bytes,
            set.entry_count,
            asset_total,
        );
        let mut assets = Vec::with_capacity(wallets.len());
        for (seed, balance) in wallets {
            let address = crate::wallet_keys::account_keypair(seed).address();
            if assets.iter().any(|a: &AssetClaim| a.address == address) {
                return Err(ReservesError::Invalid(
                    "The same pocket is listed twice.".into(),
                ));
            }
            let ownership_proof = prove_account_ownership(chain, seed, &challenge)
                .map_err(|e| ReservesError::Invalid(e.to_string()))?;
            assets.push(AssetClaim {
                address,
                balance: *balance,
                ownership_proof,
            });
        }
        let surplus_proof = pq_proof.to_bytes();
        Ok(Self {
            label: set.label.clone(),
            as_of_unix: set.as_of_unix,
            entry_count: set.entry_count,
            assets,
            surplus_proof,
        })
    }

    /// Signs the asset side with each wallet seed and proves 120-bit solvency at an explicit
    /// chain `epoch` using PQ-128 (suite `0x02`, SHA3-384) [`PqSolvencyProofV3`].
    pub fn build_at_epoch(
        chain: &ChainDomain,
        set: &LiabilitySet,
        wallets: &[([u8; 32], Amount)],
        epoch: u64,
        entropy: [u8; 32],
    ) -> Result<Self, ReservesError> {
        Self::build_inner(chain, set, wallets, epoch, true, entropy)
    }

    /// Signs the asset side and proves 120-bit solvency at an explicit `epoch` using V3 suite
    /// `0x01` (SHA-256). Prefer [`Self::build_at_epoch`] (PQ-128 suite `0x02`) for new reports.
    pub fn build_v3_suite01_at_epoch(
        chain: &ChainDomain,
        set: &LiabilitySet,
        wallets: &[([u8; 32], Amount)],
        epoch: u64,
        entropy: [u8; 32],
    ) -> Result<Self, ReservesError> {
        Self::build_inner(chain, set, wallets, epoch, false, entropy)
    }

    /// Signs the asset side with each wallet seed and proves 120-bit solvency with a deterministic
    /// PQ-128 (suite `0x02`) V3 STARK at [`default_reserves_epoch`]`(set.as_of_unix)`. `wallets`
    /// pairs a seed with its account's current balance. Fails with [`ReservesError::Short`] when
    /// the accounts hold less than customers are owed.
    pub fn build(
        chain: &ChainDomain,
        set: &LiabilitySet,
        wallets: &[([u8; 32], Amount)],
        entropy: [u8; 32],
    ) -> Result<Self, ReservesError> {
        Self::build_at_epoch(
            chain,
            set,
            wallets,
            default_reserves_epoch(set.as_of_unix),
            entropy,
        )
    }

    fn to_wire(&self) -> wire::ReservesReportWire {
        wire::ReservesReportWire {
            label: self.label.clone(),
            as_of_unix: self.as_of_unix,
            entry_count: self.entry_count,
            assets: self
                .assets
                .iter()
                .map(|a| wire::AssetClaimWire {
                    address: a.address,
                    balance: a.balance,
                    ownership_proof: a.ownership_proof.clone(),
                })
                .collect(),
            surplus_proof: self.surplus_proof.clone(),
        }
    }

    fn from_wire(w: wire::ReservesReportWire) -> Self {
        Self {
            label: w.label,
            as_of_unix: w.as_of_unix,
            entry_count: w.entry_count,
            assets: w
                .assets
                .into_iter()
                .map(|a| AssetClaim {
                    address: a.address,
                    balance: a.balance,
                    ownership_proof: a.ownership_proof,
                })
                .collect(),
            surplus_proof: w.surplus_proof,
        }
    }

    /// What the report counts as held.
    pub fn asset_total(&self) -> Option<Amount> {
        self.assets
            .iter()
            .try_fold(Amount::ZERO, |t, a| t.checked_add(a.balance))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_wire().to_bytes()
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ReservesError> {
        wire::ReservesReportWire::from_bytes(raw)
            .map(Self::from_wire)
            .map_err(|_| ReservesError::Malformed)
    }

    pub fn to_text(&self) -> String {
        self.to_wire().to_text()
    }

    pub fn from_text(text: &str) -> Result<Self, ReservesError> {
        wire::ReservesReportWire::from_text(text)
            .map(Self::from_wire)
            .map_err(|_| ReservesError::Malformed)
    }
}

/// Checks a whole report: the report is well-formed, no account is counted twice, each account's
/// owner signed this report's `PqCustomerTree` root and asset total, the post-quantum STARK proves
/// the accounts cover the hidden total owed (supporting 120-bit V3 PQ-128/suite `0x01` as well as
/// legacy 60-bit V2 reports at any real epoch), and each account still holds at least what was
/// counted (read through `balance_now`).
pub fn verify_reserves(
    chain: &ChainDomain,
    report: &ReservesReport,
    balance_now: &mut dyn FnMut(&Address) -> Result<Amount, String>,
) -> Result<ReservesSummary, ReservesError> {
    verify_reserves_at_epoch(chain, report, None, false, balance_now)
}

/// Checks a whole report with optional pinning of the STARK statement `expected_epoch` and
/// optional PQ-128 suite `0x02` enforcement (`require_pq128 = true` rejects suite `0x01`
/// downgrades).
pub fn verify_reserves_at_epoch(
    chain: &ChainDomain,
    report: &ReservesReport,
    expected_epoch: Option<u64>,
    require_pq128: bool,
    balance_now: &mut dyn FnMut(&Address) -> Result<Amount, String>,
) -> Result<ReservesSummary, ReservesError> {
    check_label(&report.label)?;
    if report.entry_count == 0 || report.entry_count > MAX_RESERVES_LEAVES {
        return Err(ReservesError::Malformed);
    }
    let entry_count = usize::try_from(report.entry_count).unwrap_or(usize::MAX);
    if report.assets.is_empty() || report.assets.len() > MAX_RESERVES_ADDRESSES {
        return Err(ReservesError::Malformed);
    }

    // Each account counts once. Every ownership proof in a report signs the same challenge, so
    // without this an account listed ten times with one proof would count ten times.
    let mut distinct = std::collections::BTreeSet::new();
    for a in &report.assets {
        if !distinct.insert(a.address) {
            return Err(ReservesError::Invalid(
                "The report counts the same pocket twice. Don't trust it.".into(),
            ));
        }
    }

    let asset_total = report.asset_total().ok_or(ReservesError::Malformed)?;
    if asset_total.bits() > MAX_SOLVENCY_VALUE {
        return Err(ReservesError::Malformed);
    }

    let parsed = parse_solvency_proof(&report.surplus_proof)?;
    if parsed.is_legacy_v2() && asset_total.bits() > u128::from(MAX_NOTE_VALUE) {
        return Err(ReservesError::Malformed);
    }
    let pq_root_bytes = digest_bytes(&parsed.customer_tree_root());

    // Every asset account's hybrid ownership proof must sign this exact report challenge.
    let challenge = ReservesReport::challenge(
        &report.label,
        report.as_of_unix,
        &pq_root_bytes,
        report.entry_count,
        asset_total,
    );
    for a in &report.assets {
        match verify_ownership(chain, &a.ownership_proof, &challenge) {
            Ok(addr) if addr == a.address => {}
            _ => return Err(ReservesError::BadOwnershipProof(a.address)),
        }
    }

    let expected_custodian = reserves_custodian_id(&report.label);
    let (epoch, proof_suite_id, is_legacy_v2) = match &parsed {
        ParsedSolvencyProof::V3(pq_proof) => {
            if pq_proof.statement.public_assets_bits != asset_total.bits()
                || pq_proof.statement.timestamp_unix != report.as_of_unix
                || pq_proof.statement.custodian_id != expected_custodian
                || expected_epoch.is_some_and(|want| pq_proof.statement.epoch != want)
            {
                return Err(ReservesError::BadSurplusProof);
            }
            let verify_res = if require_pq128 {
                verify_solvency_v3_pq128(pq_proof)
            } else {
                verify_solvency_v3(pq_proof)
            };
            if verify_res.is_err() {
                return Err(ReservesError::BadSurplusProof);
            }
            (pq_proof.statement.epoch, pq_proof.suite_id(), false)
        }
        ParsedSolvencyProof::LegacyV2(pq_proof) => {
            if pq_proof.statement.public_assets_bits != asset_total.bits()
                || pq_proof.statement.timestamp_unix != report.as_of_unix
                || pq_proof.statement.custodian_id != expected_custodian
                || expected_epoch.is_some_and(|want| pq_proof.statement.epoch != want)
            {
                return Err(ReservesError::BadSurplusProof);
            }
            let verify_res = if require_pq128 {
                verify_pq_solvency_pq128(pq_proof)
            } else {
                verify_pq_solvency(pq_proof)
            };
            if verify_res.is_err() {
                return Err(ReservesError::BadSurplusProof);
            }
            (pq_proof.statement.epoch, pq_proof.suite_id(), true)
        }
    };

    // Live on-chain balances must still cover what the report counted.
    let mut addresses = Vec::with_capacity(report.assets.len());
    let mut asset_total_now = Amount::ZERO;
    for a in &report.assets {
        let now = balance_now(&a.address).map_err(ReservesError::Lookup)?;
        if now < a.balance {
            return Err(ReservesError::BalanceMoved {
                address: a.address,
                counted: a.balance,
                now,
            });
        }
        asset_total_now = asset_total_now.saturating_add(now);
        addresses.push(a.address);
    }

    Ok(ReservesSummary {
        label: report.label.clone(),
        as_of_unix: report.as_of_unix,
        entries: entry_count,
        asset_total,
        asset_total_now,
        addresses,
        liabilities_root: Hash32(pq_root_bytes),
        epoch,
        proof_suite_id,
        is_legacy_v2,
    })
}

/// Checks that this customer's own balance is in the report's post-quantum `RPO-256` Merkle-sum
/// tree (dispatching 120-bit V3 or legacy 60-bit V2 inclusion automatically).
///
/// `expected_customer_id` is the id the customer knows themselves by at the shop (their account
/// email or number), and `expected_min_balance` is the least the customer says they are owed.
/// Both come from the customer, never from the entry: the leaf's tag is recomputed from
/// `expected_customer_id`, so an entry made for anyone else doesn't match, and the entry's
/// balance must reach `expected_min_balance`. Without this a shop could count one balance once
/// and hand the same entry to many customers.
///
/// Run it with [`verify_reserves`] or [`verify_reserves_at_epoch`], which checks the report as a
/// whole.
pub fn check_entry(
    report: &ReservesReport,
    entry: &ReservesEntry,
    expected_customer_id: &str,
    expected_min_balance: Amount,
) -> Result<(), ReservesError> {
    if entry.label != report.label || entry.as_of_unix != report.as_of_unix {
        return Err(ReservesError::EntryForAnotherReport);
    }
    let expected_id = expected_customer_id.trim();
    if expected_id.is_empty() || entry.customer_id != expected_id {
        return Err(ReservesError::EntryForAnotherCustomer);
    }
    if report.entry_count == 0
        || report.entry_count > MAX_RESERVES_LEAVES
        || entry.index >= report.entry_count
        || entry.siblings.len() != expected_tree_depth(report.entry_count)
    {
        return Err(ReservesError::EntryNotIncluded);
    }
    let parsed = parse_solvency_proof(&report.surplus_proof)?;
    let expected_tag =
        reserves_customer_tag(&report.label, report.as_of_unix, &entry.salt, expected_id);
    let included = match &parsed {
        ParsedSolvencyProof::V3(pq_proof) => {
            let mut pq_entry = PqCustomerReserveEntryV3 {
                leaf_index: entry.index,
                customer_tag: pq_canonical_digest(&expected_tag.0),
                balance_bits: entry.balance.bits(),
                salt: pq_salt_fp(&entry.salt),
                siblings: entry.siblings.clone(),
            };
            let ok = pq_entry.verify_against_root(&pq_proof.statement.customer_tree_root);
            xcr_crypto::zeroize_slice(&mut pq_entry.salt);
            for sib in &mut pq_entry.siblings {
                xcr_crypto::zeroize_slice(&mut sib.hash);
                xcr_crypto::zeroize_slice(std::slice::from_mut(&mut sib.sum_bits));
            }
            ok
        }
        ParsedSolvencyProof::LegacyV2(pq_proof) => {
            let balance_bits =
                u64::try_from(entry.balance.bits()).map_err(|_| ReservesError::EntryNotIncluded)?;
            let mut siblings = Vec::with_capacity(entry.siblings.len());
            for sib in &entry.siblings {
                let sum_bits =
                    u64::try_from(sib.sum_bits).map_err(|_| ReservesError::EntryNotIncluded)?;
                siblings.push(PqCustomerSumSibling {
                    hash: sib.hash,
                    sum_bits,
                });
            }
            let mut pq_entry = PqCustomerReserveEntry {
                leaf_index: entry.index,
                customer_tag: pq_canonical_digest(&expected_tag.0),
                balance_bits,
                salt: pq_salt_fp(&entry.salt),
                siblings,
            };
            let ok = pq_entry.verify_against_root(&pq_proof.statement.customer_tree_root);
            xcr_crypto::zeroize_slice(&mut pq_entry.salt);
            for sib in &mut pq_entry.siblings {
                xcr_crypto::zeroize_slice(&mut sib.hash);
                xcr_crypto::zeroize_slice(std::slice::from_mut(&mut sib.sum_bits));
            }
            ok
        }
    };
    if !included {
        return Err(ReservesError::EntryNotIncluded);
    }
    if entry.balance < expected_min_balance {
        return Err(ReservesError::EntryBalanceTooLow {
            counted: entry.balance,
            expected: expected_min_balance,
        });
    }
    Ok(())
}

/// Reads a liabilities list: one `customer id,balance` per line (balance in XCR, e.g. `12.5`).
/// Blank lines, `#` comments and a `customer,balance` header are skipped.
pub fn parse_liabilities_csv(text: &str) -> Result<Vec<Liability>, ReservesError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (id, bal) = t.rsplit_once(',').ok_or_else(|| {
            ReservesError::Invalid(format!("Line {}: expected `customer id,balance`.", n + 1))
        })?;
        let id = id.trim().trim_matches('"');
        let bal = bal.trim().trim_matches('"');
        if out.is_empty() && bal.eq_ignore_ascii_case("balance") {
            continue;
        }
        let balance = crate::payment_uri::parse_decimal_xcr(bal).ok_or_else(|| {
            ReservesError::Invalid(format!("Line {}: `{bal}` isn't an XCR amount.", n + 1))
        })?;
        out.push(Liability {
            customer_id: id.to_owned(),
            balance,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xcr(n: u128) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn books() -> Vec<Liability> {
        vec![
            Liability {
                customer_id: "alice@example".into(),
                balance: xcr(40),
            },
            Liability {
                customer_id: "bob@example".into(),
                balance: xcr(25),
            },
            Liability {
                customer_id: "carol@example".into(),
                balance: Amount::from_chips(150).unwrap(),
            },
        ]
    }

    const HOT: [u8; 32] = [0x21; 32];
    const COLD: [u8; 32] = [0x22; 32];

    fn report(pad: usize, hot: Amount, cold: Amount) -> (ReservesReport, LiabilitySet) {
        let set =
            commit_liabilities("Example Exchange", 1_800_000_000, &books(), pad, [7; 32]).unwrap();
        let r = ReservesReport::build(
            &crate::TEST_CHAIN,
            &set,
            &[(HOT, hot), (COLD, cold)],
            [8; 32],
        )
        .unwrap();
        (r, set)
    }

    fn chain(r: &ReservesReport) -> impl FnMut(&Address) -> Result<Amount, String> + '_ {
        move |a| {
            Ok(r.assets
                .iter()
                .find(|x| x.address == *a)
                .map(|x| x.balance)
                .unwrap_or(Amount::ZERO))
        }
    }

    #[test]
    fn a_solvent_shop_proves_reserves_and_each_customer_finds_their_balance() {
        let (r, set) = report(5, xcr(50), xcr(20));
        assert_eq!(r.entry_count(), 5);
        let text = r.to_text();
        let back = ReservesReport::from_text(&text).unwrap();
        assert_eq!(back, r);
        let s = verify_reserves(&crate::TEST_CHAIN, &back, &mut chain(&r)).unwrap();
        assert_eq!(s.asset_total, xcr(70));
        assert_eq!(s.entries, 5);
        assert_eq!(s.addresses.len(), 2);
        assert_eq!(s.liabilities_root.0, r.pq_customer_tree_root().unwrap());

        for (e, l) in set.entries.iter().zip(books()) {
            let e2 = ReservesEntry::from_code(&e.to_code()).unwrap();
            assert_eq!(&e2, e);
            check_entry(&back, &e2, &l.customer_id, l.balance).unwrap();
        }
        // A customer whose balance was understated finds out.
        let mut lowered = set.entries[0].clone();
        lowered.balance = xcr(1);
        assert_eq!(
            check_entry(&back, &lowered, "alice@example", xcr(1)),
            Err(ReservesError::EntryNotIncluded)
        );
    }

    /// XCR-19: one leaf can't be handed to many customers, and a customer can't be listed twice.
    #[test]
    fn one_leaf_cannot_stand_in_for_many_customers() {
        let (r, set) = report(0, xcr(50), xcr(20));
        let alice = &set.entries[0];
        check_entry(&r, alice, "alice@example", xcr(40)).unwrap();
        // Surrounding whitespace in what the customer typed doesn't matter.
        check_entry(&r, alice, "  alice@example\n", xcr(40)).unwrap();

        // Bob is handed Alice's entry: it opens a real leaf, but not one made for Bob.
        assert_eq!(
            check_entry(&r, alice, "bob@example", xcr(25)),
            Err(ReservesError::EntryForAnotherCustomer)
        );
        // Relabelling the entry as Bob's doesn't help: the tag is bound to the customer id.
        let mut relabelled = alice.clone();
        relabelled.customer_id = "bob@example".into();
        assert_eq!(
            check_entry(&r, &relabelled, "bob@example", xcr(25)),
            Err(ReservesError::EntryNotIncluded)
        );
        // A customer owed more than the leaf counts is told so.
        assert_eq!(
            check_entry(&r, alice, "alice@example", xcr(41)),
            Err(ReservesError::EntryBalanceTooLow {
                counted: xcr(40),
                expected: xcr(41),
            })
        );
        // The customer must say who they are.
        assert_eq!(
            check_entry(&r, alice, "  ", Amount::ZERO),
            Err(ReservesError::EntryForAnotherCustomer)
        );
    }

    /// XCR-19: a shop holding 50 lists that account twice, signs the doubled total with the
    /// account's own key, and proves solvency against it. Every signature and STARK proof is
    /// genuine; only the duplicate check stands between it and a report claiming 100.
    #[test]
    fn an_account_cannot_be_counted_twice() {
        let owed = vec![Liability {
            customer_id: "alice@example".into(),
            balance: xcr(90),
        }];
        let set = commit_liabilities("Thin Exchange", 1_800_000_000, &owed, 0, [3; 32]).unwrap();
        let claimed_total = xcr(100);
        let pq_proof = prove_solvency_v3_pq128(
            &set.tree,
            claimed_total.bits(),
            set.as_of_unix,
            default_reserves_epoch(set.as_of_unix),
            reserves_custodian_id(&set.label),
            &[4; 32],
        )
        .unwrap();
        let pq_root = digest_bytes(&pq_proof.statement.customer_tree_root);
        let challenge = ReservesReport::challenge(
            &set.label,
            set.as_of_unix,
            &pq_root,
            set.entry_count,
            claimed_total,
        );
        let claim = AssetClaim {
            address: crate::wallet_keys::account_keypair(&HOT).address(),
            balance: xcr(50),
            ownership_proof: prove_account_ownership(&crate::TEST_CHAIN, &HOT, &challenge).unwrap(),
        };
        let doubled = ReservesReport {
            label: set.label.clone(),
            as_of_unix: set.as_of_unix,
            entry_count: set.entry_count,
            assets: vec![claim.clone(), claim],
            surplus_proof: pq_proof.to_bytes(),
        };
        let err = verify_reserves(&crate::TEST_CHAIN, &doubled, &mut |_| Ok(xcr(50))).unwrap_err();
        assert!(
            matches!(&err, ReservesError::Invalid(m) if m.contains("same pocket twice")),
            "{err}"
        );
        // It survives the text form too.
        let back = ReservesReport::from_text(&doubled.to_text()).unwrap();
        assert!(verify_reserves(&crate::TEST_CHAIN, &back, &mut |_| Ok(xcr(50))).is_err());
    }

    #[test]
    fn an_exact_match_is_enough_but_a_shortfall_cannot_be_proven() {
        let set = commit_liabilities("Shop", 1, &books(), 0, [1; 32]).unwrap();
        let owed = set.total;
        let exact =
            ReservesReport::build(&crate::TEST_CHAIN, &set, &[(HOT, owed)], [2; 32]).unwrap();
        verify_reserves(&crate::TEST_CHAIN, &exact, &mut chain(&exact)).unwrap();
        let short = owed.checked_sub(Amount::from_bits(1)).unwrap();
        assert!(matches!(
            ReservesReport::build(&crate::TEST_CHAIN, &set, &[(HOT, short)], [2; 32]),
            Err(ReservesError::Short { .. })
        ));
    }

    #[test]
    fn balances_beyond_120_bit_stark_bound_are_rejected() {
        let huge = vec![Liability {
            customer_id: "whale@example".into(),
            balance: Amount::from_bits(MAX_SOLVENCY_VALUE + 1),
        }];
        assert!(matches!(
            commit_liabilities("Shop", 1, &huge, 0, [1; 32]),
            Err(ReservesError::Invalid(_))
        ));

        let sum_overflow = vec![
            Liability {
                customer_id: "whale1@example".into(),
                balance: Amount::from_bits(MAX_SOLVENCY_VALUE),
            },
            Liability {
                customer_id: "whale2@example".into(),
                balance: Amount::from_bits(1),
            },
        ];
        assert!(matches!(
            commit_liabilities("Shop", 1, &sum_overflow, 0, [1; 32]),
            Err(ReservesError::Invalid(_))
        ));
    }

    #[test]
    fn v3_120_bit_balances_above_60_bit_cap_prove_in_pq128_at_nonzero_epoch_and_verify() {
        // 5,000,000 XCR = 5 * 10^18 bits >> 2^60 (~1.15M XCR old V2 cap, `STARK-H03`).
        let whale_books = vec![
            Liability {
                customer_id: "institution-a@example".into(),
                balance: xcr(2_000_000),
            },
            Liability {
                customer_id: "institution-b@example".into(),
                balance: xcr(3_000_000),
            },
        ];
        assert!(whale_books[0].balance.bits() > u128::from(MAX_NOTE_VALUE));
        let set = commit_liabilities(
            "Global Whale Exchange",
            1_805_000_000,
            &whale_books,
            4,
            [0x51; 32],
        )
        .expect("120-bit V3 commits balances above 2^60");
        assert_eq!(set.total, xcr(5_000_000));

        let epoch = 42_000u64;
        let rep = ReservesReport::build_at_epoch(
            &crate::TEST_CHAIN,
            &set,
            &[(HOT, xcr(2_500_000)), (COLD, xcr(3_000_000))],
            epoch,
            [0x52; 32],
        )
        .expect("V3 PQ-128 proves 5.5M XCR reserves at non-zero epoch");
        assert_eq!(rep.solvency_epoch(), Some(epoch));
        assert_eq!(
            rep.proof_suite_id(),
            Some(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1)
        );

        let rep_back = ReservesReport::from_text(&rep.to_text()).unwrap();
        assert_eq!(rep_back, rep);

        // Pin both the real non-zero epoch and PQ-128 suite 0x02.
        let summary = verify_reserves_at_epoch(
            &crate::TEST_CHAIN,
            &rep_back,
            Some(epoch),
            true,
            &mut chain(&rep_back),
        )
        .expect("V3 PQ-128 report verifies at real non-zero epoch");
        assert_eq!(summary.epoch, epoch);
        assert_eq!(summary.proof_suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        assert!(!summary.is_legacy_v2);
        assert_eq!(summary.asset_total, xcr(5_500_000));

        // Wrong expected epoch is rejected.
        assert_eq!(
            verify_reserves_at_epoch(
                &crate::TEST_CHAIN,
                &rep_back,
                Some(epoch + 1),
                true,
                &mut chain(&rep_back),
            ),
            Err(ReservesError::BadSurplusProof)
        );

        // Tampering with statement.epoch inside surplus_proof breaks STARK transcript binding.
        let mut tampered_epoch = rep_back.clone();
        let mut proof = tampered_epoch.solvency_proof().unwrap();
        proof.statement.epoch = epoch + 1;
        tampered_epoch.surplus_proof = proof.to_bytes();
        assert_eq!(
            verify_reserves_at_epoch(
                &crate::TEST_CHAIN,
                &tampered_epoch,
                Some(epoch + 1),
                true,
                &mut chain(&tampered_epoch),
            ),
            Err(ReservesError::BadSurplusProof)
        );

        // Both whale customers round-trip V4 120-bit entry codes and verify inclusion.
        for (entry, liab) in set.entries.iter().zip(&whale_books) {
            let decoded = ReservesEntry::from_code(&entry.to_code()).unwrap();
            assert_eq!(&decoded, entry);
            check_entry(&rep_back, &decoded, &liab.customer_id, liab.balance).unwrap();
        }
    }

    #[test]
    fn v3_suite01_downgrade_is_rejected_when_pq128_required() {
        let set =
            commit_liabilities("Suite01 Exchange", 1_800_000_000, &books(), 0, [0x61; 32]).unwrap();
        let rep = ReservesReport::build_v3_suite01_at_epoch(
            &crate::TEST_CHAIN,
            &set,
            &[(HOT, xcr(80))],
            99,
            [0x62; 32],
        )
        .unwrap();
        assert_eq!(rep.proof_suite_id(), Some(PROOF_SUITE_GOLDILOCKS_SHA256_V1));
        assert_eq!(rep.solvency_epoch(), Some(99));

        let summary = verify_reserves(&crate::TEST_CHAIN, &rep, &mut chain(&rep)).unwrap();
        assert_eq!(summary.epoch, 99);
        assert_eq!(summary.proof_suite_id, PROOF_SUITE_GOLDILOCKS_SHA256_V1);
        assert!(!summary.is_legacy_v2);

        assert_eq!(
            verify_reserves_at_epoch(&crate::TEST_CHAIN, &rep, Some(99), true, &mut chain(&rep),),
            Err(ReservesError::BadSurplusProof)
        );
    }

    #[test]
    fn legacy_v2_60_bit_report_and_v3_wire_entry_still_decode_and_verify() {
        use xcr_stark_circuits::{build_pq_customer_tree, prove_pq_solvency};

        let label = "Legacy V2 Custodian";
        let as_of_unix = 1_800_000_000u64;
        let salt_a = [0xA1u8; 16];
        let salt_b = [0xB2u8; 16];
        let bal_a = xcr(40);
        let bal_b = xcr(25);
        let tag_a = reserves_customer_tag(label, as_of_unix, &salt_a, "alice@example");
        let tag_b = reserves_customer_tag(label, as_of_unix, &salt_b, "bob@example");
        let (legacy_tree, legacy_entries) = build_pq_customer_tree(&[
            (
                pq_canonical_digest(&tag_a.0),
                u64::try_from(bal_a.bits()).unwrap(),
                pq_salt_fp(&salt_a),
            ),
            (
                pq_canonical_digest(&tag_b.0),
                u64::try_from(bal_b.bits()).unwrap(),
                pq_salt_fp(&salt_b),
            ),
        ])
        .unwrap();
        let assets = xcr(70);
        let legacy_proof = prove_pq_solvency(
            &legacy_tree,
            assets.bits(),
            as_of_unix,
            7,
            reserves_custodian_id(label),
            &[0x77; 32],
        )
        .unwrap();
        let root_bytes = digest_bytes(&legacy_proof.statement.customer_tree_root);
        let challenge = ReservesReport::challenge(label, as_of_unix, &root_bytes, 2, assets);
        let legacy_report = ReservesReport {
            label: label.to_owned(),
            as_of_unix,
            entry_count: 2,
            assets: vec![AssetClaim {
                address: crate::wallet_keys::account_keypair(&HOT).address(),
                balance: assets,
                ownership_proof: prove_account_ownership(&crate::TEST_CHAIN, &HOT, &challenge)
                    .unwrap(),
            }],
            surplus_proof: legacy_proof.to_bytes(),
        };

        let decoded_report = ReservesReport::from_text(&legacy_report.to_text()).unwrap();
        assert!(decoded_report.solvency_proof().is_err());
        assert!(
            decoded_report
                .parsed_solvency_proof()
                .unwrap()
                .is_legacy_v2()
        );
        let summary = verify_reserves(
            &crate::TEST_CHAIN,
            &decoded_report,
            &mut chain(&decoded_report),
        )
        .expect("legacy V2 60-bit report verifies for backwards compatibility");
        assert!(summary.is_legacy_v2);
        assert_eq!(summary.epoch, 7);
        assert_eq!(summary.proof_suite_id, PROOF_SUITE_GOLDILOCKS_SHA256_V1);

        // Require PQ-128 rejects suite 0x01 legacy V2 report.
        assert_eq!(
            verify_reserves_at_epoch(
                &crate::TEST_CHAIN,
                &decoded_report,
                Some(7),
                true,
                &mut chain(&decoded_report),
            ),
            Err(ReservesError::BadSurplusProof)
        );

        // Encode Alice's opening with legacy V3 60-bit wire (`wire::ReservesEntryWire`) and verify!
        let legacy_wire_entry = wire::ReservesEntryWire {
            label: label.to_owned(),
            as_of_unix,
            index: legacy_entries[0].leaf_index,
            customer_id: "alice@example".into(),
            salt: salt_a,
            balance: bal_a,
            siblings: legacy_entries[0]
                .siblings
                .iter()
                .map(|s| wire::ReservesSiblingWire {
                    hash_bytes: digest_bytes(&s.hash),
                    sum_bits: u128::from(s.sum_bits),
                })
                .collect(),
        };
        let entry = ReservesEntry::from_code(&legacy_wire_entry.to_code())
            .expect("legacy V3 60-bit wire entry decodes cleanly");
        check_entry(&decoded_report, &entry, "alice@example", bal_a)
            .expect("legacy V2 customer inclusion verifies");
    }

    #[test]
    fn tampering_and_moved_funds_are_caught() {
        let (r, set) = report(0, xcr(50), xcr(20));

        // Overstating an account's balance breaks its signature over the challenge.
        let mut inflated = r.clone();
        inflated.assets[0].balance = xcr(500);
        let err =
            verify_reserves(&crate::TEST_CHAIN, &inflated, &mut chain(&inflated)).unwrap_err();
        assert!(matches!(err, ReservesError::BadOwnershipProof(_)), "{err}");

        // Altering entry_count breaks the signature over the challenge.
        let mut altered_count = r.clone();
        altered_count.entry_count -= 1;
        let err = verify_reserves(&crate::TEST_CHAIN, &altered_count, &mut chain(&r)).unwrap_err();
        assert!(matches!(err, ReservesError::BadOwnershipProof(_)), "{err}");

        // Tampering with the STARK solvency proof bytes is caught as BadSurplusProof.
        let mut bad_proof = r.clone();
        let last = bad_proof.surplus_proof.len() - 1;
        bad_proof.surplus_proof[last] ^= 0x01;
        assert_eq!(
            verify_reserves(&crate::TEST_CHAIN, &bad_proof, &mut chain(&r)),
            Err(ReservesError::BadSurplusProof)
        );

        // Tampering with a Merkle-sum sibling's sum_bits or leaf index fails inclusion.
        let mut bad_sib = set.entries[0].clone();
        bad_sib.siblings[0].sum_bits = bad_sib.siblings[0].sum_bits.wrapping_add(1);
        assert_eq!(
            check_entry(&r, &bad_sib, "alice@example", xcr(40)),
            Err(ReservesError::EntryNotIncluded)
        );
        let mut bad_idx = set.entries[0].clone();
        bad_idx.index = r.entry_count;
        assert_eq!(
            check_entry(&r, &bad_idx, "alice@example", xcr(40)),
            Err(ReservesError::EntryNotIncluded)
        );

        // Funds moved out after the report was made.
        let err = verify_reserves(&crate::TEST_CHAIN, &r, &mut |_| Ok(xcr(1))).unwrap_err();
        assert!(matches!(err, ReservesError::BalanceMoved { .. }), "{err}");

        // An entry from another report is told apart.
        let other = commit_liabilities("Other", 1_800_000_000, &books(), 0, [7; 32]).unwrap();
        assert_eq!(
            check_entry(&r, &other.entries[0], "alice@example", xcr(40)),
            Err(ReservesError::EntryForAnotherReport)
        );
    }

    #[test]
    fn legacy_v1_and_v2_reports_and_v1_entries_are_rejected_as_malformed() {
        let (r, set) = report(0, xcr(50), xcr(20));
        let mut v2_bytes = r.to_bytes();
        v2_bytes[0] = 2;
        assert_eq!(
            ReservesReport::from_bytes(&v2_bytes),
            Err(ReservesError::Malformed)
        );
        v2_bytes[0] = 1;
        assert_eq!(
            ReservesReport::from_bytes(&v2_bytes),
            Err(ReservesError::Malformed)
        );

        let v2_text = format!("{RESERVES_REPORT_PREFIX}{}", hex_encode(&v2_bytes));
        assert_eq!(
            ReservesReport::from_text(&v2_text),
            Err(ReservesError::Malformed)
        );

        let mut v1_entry_raw = hex_decode(
            set.entries[0]
                .to_code()
                .strip_prefix(RESERVES_ENTRY_PREFIX)
                .unwrap(),
        )
        .unwrap();
        v1_entry_raw[0] = 1;
        let v1_entry_code = format!("{RESERVES_ENTRY_PREFIX}{}", hex_encode(&v1_entry_raw));
        assert_eq!(
            ReservesEntry::from_code(&v1_entry_code),
            Err(ReservesError::Malformed)
        );
    }

    #[test]
    fn pq_tag_and_salt_mapping_preserve_full_collision_resistance() {
        // Flipping bit 60 (well above the old 32-bit truncation window) in any 64-bit chunk
        // changes the canonical 252-bit Goldilocks digest.
        let base = [0x11u8; 32];
        let base_digest = pq_canonical_digest(&base);
        for chunk_idx in 0..4 {
            let mut flipped = base;
            flipped[chunk_idx * 8 + 7] ^= 0x10; // bit 60 of this 64-bit limb
            assert_ne!(pq_canonical_digest(&flipped), base_digest);
        }

        // Flipping any high bit of the 16-byte salt changes the 189-bit domain-hashed salt.
        let salt_a = [0x22u8; 16];
        let mut salt_b = salt_a;
        salt_b[7] ^= 0x80;
        assert_ne!(pq_salt_fp(&salt_a), pq_salt_fp(&salt_b));
    }

    #[test]
    fn liabilities_csv_is_read_with_or_without_a_header() {
        let l =
            parse_liabilities_csv("customer,balance\n# note\nalice, 1.5\n\n\"b,c\",2\n").unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].balance, Amount::from_chips(150).unwrap());
        assert_eq!(l[1].customer_id, "b,c");
        assert!(parse_liabilities_csv("alice;1").is_err());
        assert!(
            commit_liabilities(
                "x",
                0,
                &l.iter()
                    .cloned()
                    .chain(l.iter().cloned())
                    .collect::<Vec<_>>(),
                0,
                [0; 32]
            )
            .is_err()
        );
    }

    #[test]
    fn insolvent_exchange_cannot_splice_real_customer_root_onto_dummy_zero_xcr_proof() {
        // Real customer liabilities total 1,000,000 XCR.
        let real_books = vec![
            Liability {
                customer_id: "alice@example".into(),
                balance: xcr(600_000),
            },
            Liability {
                customer_id: "bob@example".into(),
                balance: xcr(400_000),
            },
        ];
        let real_set =
            commit_liabilities("Insolvent Exchange", 1_800_000_000, &real_books, 0, [9; 32])
                .unwrap();

        // Exchange actually holds only 1 bit of assets.
        let tiny_assets = Amount::from_bits(1);

        // Attacker builds a fake 0-XCR liability tree and a valid PQ STARK proof for 1 bit.
        let dummy_books = vec![Liability {
            customer_id: "ghost@example".into(),
            balance: Amount::ZERO,
        }];
        let dummy_set = commit_liabilities(
            "Insolvent Exchange",
            1_800_000_000,
            &dummy_books,
            0,
            [5; 32],
        )
        .unwrap();
        let dummy_pq = prove_solvency_v3_pq128(
            &dummy_set.tree,
            tiny_assets.bits(),
            dummy_set.as_of_unix,
            default_reserves_epoch(dummy_set.as_of_unix),
            reserves_custodian_id(&dummy_set.label),
            &[6; 32],
        )
        .unwrap();

        // Case 1: splice `real_set.tree.root` onto `dummy_pq` and sign the challenge honestly.
        // Ownership passes, but `verify_pq_solvency` rejects because the STARK binds the root.
        let mut spliced_pq = dummy_pq.clone();
        spliced_pq.statement.customer_tree_root = real_set.tree.root;
        let real_root = real_set.pq_customer_tree_root();
        let challenge_spliced = ReservesReport::challenge(
            &real_set.label,
            real_set.as_of_unix,
            &real_root,
            real_set.entry_count,
            tiny_assets,
        );
        let forged_spliced = ReservesReport {
            label: real_set.label.clone(),
            as_of_unix: real_set.as_of_unix,
            entry_count: real_set.entry_count,
            assets: vec![AssetClaim {
                address: crate::wallet_keys::account_keypair(&HOT).address(),
                balance: tiny_assets,
                ownership_proof: prove_account_ownership(
                    &crate::TEST_CHAIN,
                    &HOT,
                    &challenge_spliced,
                )
                .unwrap(),
            }],
            surplus_proof: spliced_pq.to_bytes(),
        };
        assert_eq!(
            verify_reserves(&crate::TEST_CHAIN, &forged_spliced, &mut |_| Ok(
                tiny_assets
            )),
            Err(ReservesError::BadSurplusProof)
        );

        // Case 2: publish the dummy 0-XCR report unchanged. Every real customer's entry is
        // rejected because it is not included in the signed zero-sum root.
        let dummy_report = ReservesReport::build(
            &crate::TEST_CHAIN,
            &dummy_set,
            &[(HOT, tiny_assets)],
            [6; 32],
        )
        .unwrap();
        verify_reserves(&crate::TEST_CHAIN, &dummy_report, &mut |_| Ok(tiny_assets)).unwrap();
        assert_eq!(
            check_entry(
                &dummy_report,
                &real_set.entries[0],
                "alice@example",
                xcr(600_000)
            ),
            Err(ReservesError::EntryNotIncluded)
        );

        // On a real solvent report, PQ customer inclusion passes and ReservesEntry::Debug
        // redacts secret fields including siblings.
        let (good, good_set) = report(4, xcr(50), xcr(20));
        check_entry(&good, &good_set.entries[0], "alice@example", xcr(40)).unwrap();
        let pq_entry = good_set.pq_entry_for_customer(0).unwrap();
        assert!(
            pq_entry
                .verify_against_root(&good.solvency_proof().unwrap().statement.customer_tree_root)
        );
        let dbg = format!("{:?}", good_set.entries[0]);
        assert!(!dbg.contains("alice@example"));
        assert!(dbg.contains("[redacted]"));
    }

    #[test]
    fn u64_por_entry_above_u32_max_roundtrips_wire_v4_and_verifies() {
        use xcr_stark_circuits::pq_reserves::{customer_leaf_commitment_v3, rpo_merge_sum_v3};

        // Construct a depth-34 V3 120-bit Merkle-sum inclusion path (`2^34 = 17.18 billion` leaves)
        // with `leaf_index = u32::MAX + 1_337` (`4,294,968,632 > u32::MAX`, `[H-01]`) and balance
        // exceeding 60 bits (`2,000,000 XCR > 2^60`).
        let label = "Global 10B Exchange";
        let as_of_unix = 1_900_000_000u64;
        let customer_id = "alice-billion@example";
        let salt = [0x4Au8; 16];
        let balance = xcr(2_000_000);
        let balance_bits = balance.bits();
        let entry_count: u64 = 1u64 << 34;
        let leaf_index: u64 = u64::from(u32::MAX) + 1_337;
        assert!(leaf_index > u64::from(u32::MAX));
        assert!(leaf_index < entry_count);
        assert_eq!(expected_tree_depth(entry_count), 34);

        let tag = reserves_customer_tag(label, as_of_unix, &salt, customer_id);
        let pq_tag = pq_canonical_digest(&tag.0);
        let pq_salt = pq_salt_fp(&salt);

        // Compute the exact 34-level V3 RPO-256 Merkle-sum root for this high-index leaf.
        let mut cur_hash = customer_leaf_commitment_v3(&pq_tag, balance_bits, &pq_salt)
            .expect("valid v3 customer leaf commitment");
        let mut cur_sum = balance_bits;
        let mut siblings = Vec::with_capacity(34);
        let mut idx = leaf_index;
        for level in 0..34u64 {
            let sib_hash = [
                Fp::new(0x1000 + level),
                Fp::new(0x2000 + level),
                Fp::new(0x3000 + level),
                Fp::new(0x4000 + level),
            ];
            let sib_sum = u128::from(100u64 + level) + (1u128 << 61);
            siblings.push(PqCustomerSumSiblingV3 {
                hash: sib_hash,
                sum_bits: sib_sum,
            });
            let (parent_hash, parent_sum) = if (idx & 1) == 0 {
                rpo_merge_sum_v3(&cur_hash, cur_sum, &sib_hash, sib_sum).unwrap()
            } else {
                rpo_merge_sum_v3(&sib_hash, sib_sum, &cur_hash, cur_sum).unwrap()
            };
            cur_hash = parent_hash;
            cur_sum = parent_sum;
            idx >>= 1;
        }
        assert_eq!(idx, 0);
        let expected_root = cur_hash;

        // 1. Direct `PqCustomerReserveEntryV3` verifies with `leaf_index > u32::MAX`.
        let pq_entry = PqCustomerReserveEntryV3 {
            leaf_index,
            customer_tag: pq_tag,
            balance_bits,
            salt: pq_salt,
            siblings: siblings.clone(),
        };
        assert!(pq_entry.verify_against_root(&expected_root));

        // 2. `ReservesEntry` wire V4 (`xcrreserve1_`) round-trips full `u64` index and 120-bit sums.
        let entry = ReservesEntry {
            label: label.to_owned(),
            as_of_unix,
            index: leaf_index,
            customer_id: customer_id.to_owned(),
            salt,
            balance,
            siblings,
        };
        let decoded_entry = ReservesEntry::from_code(&entry.to_code()).unwrap();
        assert_eq!(decoded_entry.index, leaf_index);
        assert_eq!(decoded_entry, entry);

        // 3. `ReservesReport` wire V4 (`xcrreserves1_`) round-trips `u64` `entry_count > u32::MAX`
        //    and `check_entry` verifies inclusion against the report's committed V3 STARK root!
        let (template_report, _) = report(0, xcr(100), xcr(100));
        let mut proof = template_report.solvency_proof().unwrap();
        proof.statement.customer_tree_root = expected_root;
        let huge_report = ReservesReport {
            label: label.to_owned(),
            as_of_unix,
            entry_count,
            assets: template_report.assets,
            surplus_proof: proof.to_bytes(),
        };
        let decoded_report = ReservesReport::from_text(&huge_report.to_text()).unwrap();
        assert_eq!(decoded_report.entry_count, entry_count);
        assert_eq!(decoded_report.entry_count_u64(), entry_count);

        check_entry(&decoded_report, &decoded_entry, customer_id, balance)
            .expect("u64 leaf_index > u32::MAX verifies through check_entry");

        // Flipping a bit in `leaf_index` (or exceeding `entry_count`) is strictly rejected!
        let mut bad_entry = decoded_entry.clone();
        bad_entry.index ^= 1;
        assert_eq!(
            check_entry(&decoded_report, &bad_entry, customer_id, balance),
            Err(ReservesError::EntryNotIncluded)
        );
        let mut oob_entry = decoded_entry;
        oob_entry.index = entry_count;
        assert_eq!(
            check_entry(&decoded_report, &oob_entry, customer_id, balance),
            Err(ReservesError::EntryNotIncluded)
        );
    }
}
