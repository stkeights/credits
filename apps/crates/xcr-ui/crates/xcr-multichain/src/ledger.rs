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

//! The wallet's record of what happened on other chains, kept encrypted on the device.
//!
//! Tax rules (the Australian Tax Office's among them) ask for the date, what was sent or
//! received, its value in local currency at that moment, what it was for, who the other party
//! was and the fee paid, kept for five years. An exchange keeps that for its customers; a
//! self-custody wallet has to keep it itself, because the fiat value at the time cannot be
//! looked up from the chain later. So each entry stores the rate it was valued at and where
//! that rate came from.
//!
//! The file is ChaCha20-Poly1305 under a key derived from the wallet's master seed. Nothing in
//! it is readable, or alterable without detection, while the wallet is locked.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Zero L1 fork impact, but changing `XCRXHST1` magic, key/nonce domain tags, or binary record
//! encoding strands users' encrypted external-chain tax and transaction history.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::fs;
use std::io;
use std::path::Path;

use zeroize::Zeroize;

use crate::sealed::{self, Reader};

const FILE: sealed::Kind = sealed::Kind {
    magic: *b"XCRXHST1",
    key_domain: "XCR.MULTICHAIN.HISTORY_KEY.V1",
    nonce_domain: "XCR.MULTICHAIN.HISTORY_NONCE.V1",
};

/// Most entries kept. At twenty payments a day this is over thirteen years; entries are never
/// dropped to make room, because they are tax records.
pub const MAX_ENTRIES: usize = 100_000;

/// Text fields longer than this are refused when read, so a damaged file cannot ask for
/// unbounded memory.
const MAX_TEXT: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EntryKind {
    Sent,
    Received,
    /// The side of a swap that came in.
    SwapIn,
    /// The side of a swap that went out.
    SwapOut,
    /// A transaction that moved nothing but cost a fee, such as a failed or cancelled send.
    FeeOnly,
}

impl EntryKind {
    pub fn slug(self) -> &'static str {
        match self {
            EntryKind::Sent => "sent",
            EntryKind::Received => "received",
            EntryKind::SwapIn => "swap_in",
            EntryKind::SwapOut => "swap_out",
            EntryKind::FeeOnly => "fee_only",
        }
    }

    fn code(self) -> u8 {
        self as u8
    }

    fn from_code(code: u8) -> Option<Self> {
        [
            EntryKind::Sent,
            EntryKind::Received,
            EntryKind::SwapIn,
            EntryKind::SwapOut,
            EntryKind::FeeOnly,
        ]
        .into_iter()
        .find(|k| k.code() == code)
    }

    /// Whether the wallet's holding of the asset went down.
    pub fn is_outgoing(self) -> bool {
        matches!(
            self,
            EntryKind::Sent | EntryKind::SwapOut | EntryKind::FeeOnly
        )
    }
}

/// What an amount was worth in local currency when it moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Valuation {
    /// ISO 4217 code, such as `AUD`.
    pub currency: String,
    /// Price of one whole unit of the asset, in millionths of the currency.
    pub unit_rate_micros: u64,
    /// Value of the amount moved, in cents.
    pub total_cents: u64,
    /// Value of the fee, in cents.
    pub fee_cents: u64,
    /// Where the rate came from, such as `Coinbase`.
    pub source: String,
}

/// One event on any chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub timestamp_unix: u64,
    pub kind: EntryKind,
    /// `xcr`, `btc`, `ltc`, `eth`, `base`, `arbitrum`, `solana` or `xrpl`.
    pub chain: String,
    /// `BTC`, `USDC` and so on.
    pub asset_ticker: String,
    /// The amount in the asset's smallest units.
    pub raw_units: u128,
    pub decimals: u8,
    /// The network fee this wallet paid, in the fee asset's smallest units; zero when receiving.
    pub fee_raw_units: u128,
    pub fee_asset_ticker: String,
    pub fee_decimals: u8,
    /// `None` when no rate was available at the time. The export says so rather than guess.
    pub valuation: Option<Valuation>,
    /// Transaction id, signature or hash.
    pub tx_reference: String,
    /// The other party's address, handle or merchant name.
    pub counterparty: String,
    /// The same on both entries of one swap.
    pub swap_group: Option<[u8; 32]>,
    pub memo: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerError {
    /// The file is not a history file, is damaged, or belongs to another wallet.
    Unreadable,
    /// The history is full.
    Full,
    Io(String),
}

/// The decrypted history, oldest entry first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    entries: Vec<LedgerEntry>,
}

impl Ledger {
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    pub fn push(&mut self, entry: LedgerEntry) -> Result<(), LedgerError> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(LedgerError::Full);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Whether an entry for this transaction is already recorded, so a poll that sees the same
    /// transfer twice does not record it twice.
    pub fn contains(&self, chain: &str, tx_reference: &str, kind: EntryKind) -> bool {
        self.entries
            .iter()
            .any(|e| e.kind == kind && e.chain == chain && e.tx_reference == tx_reference)
    }

    /// Reads the history at `path`. A missing file is an empty history; a file that will not
    /// decrypt is an error, never silently an empty history that a save would then overwrite.
    pub fn load(path: &Path, master_seed: &[u8; 32]) -> Result<Self, LedgerError> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, master_seed),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(LedgerError::Io(e.to_string())),
        }
    }

    /// Writes the history to `path`, replacing it in one step so a crash cannot leave half a
    /// file.
    pub fn save(&self, path: &Path, master_seed: &[u8; 32]) -> Result<(), LedgerError> {
        sealed::write_atomic(path, &self.seal(master_seed))
            .map_err(|e| LedgerError::Io(e.to_string()))
    }

    /// Encrypts the history. Equal contents give equal files.
    pub fn seal(&self, master_seed: &[u8; 32]) -> Vec<u8> {
        sealed::seal(&FILE, master_seed, self.encode())
    }

    pub fn open(raw: &[u8], master_seed: &[u8; 32]) -> Result<Self, LedgerError> {
        let mut data = sealed::open(&FILE, master_seed, raw).ok_or(LedgerError::Unreadable)?;
        let out = Self::decode(&data).ok_or(LedgerError::Unreadable);
        data.zeroize();
        out
    }

    /// Takes back the entry for a payment that turned out never to have left: it was not
    /// accepted by the network and nothing was charged. `true` if there was one.
    pub fn remove_sent(&mut self, chain: &str, tx_reference: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| {
            !(e.kind == EntryKind::Sent && e.chain == chain && e.tx_reference == tx_reference)
        });
        self.entries.len() != before
    }

    /// Turns the entry for a payment that was included but failed into a fee-only entry: the
    /// amount did not move, the fee was still charged. `true` if there was one.
    pub fn mark_failed(&mut self, chain: &str, tx_reference: &str) -> bool {
        let mut found = false;
        for e in self.entries.iter_mut().filter(|e| {
            e.kind == EntryKind::Sent && e.chain == chain && e.tx_reference == tx_reference
        }) {
            e.kind = EntryKind::FeeOnly;
            e.raw_units = 0;
            if let Some(v) = &mut e.valuation {
                v.total_cents = 0;
            }
            found = true;
        }
        found
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.timestamp_unix.to_le_bytes());
            out.push(e.kind.code());
            put_text(&mut out, &e.chain);
            put_text(&mut out, &e.asset_ticker);
            out.extend_from_slice(&e.raw_units.to_le_bytes());
            out.push(e.decimals);
            out.extend_from_slice(&e.fee_raw_units.to_le_bytes());
            put_text(&mut out, &e.fee_asset_ticker);
            out.push(e.fee_decimals);
            match &e.valuation {
                None => out.push(0),
                Some(v) => {
                    out.push(1);
                    put_text(&mut out, &v.currency);
                    out.extend_from_slice(&v.unit_rate_micros.to_le_bytes());
                    out.extend_from_slice(&v.total_cents.to_le_bytes());
                    out.extend_from_slice(&v.fee_cents.to_le_bytes());
                    put_text(&mut out, &v.source);
                }
            }
            put_text(&mut out, &e.tx_reference);
            put_text(&mut out, &e.counterparty);
            match &e.swap_group {
                None => out.push(0),
                Some(id) => {
                    out.push(1);
                    out.extend_from_slice(id);
                }
            }
            put_text(&mut out, &e.memo);
        }
        out
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader::new(data, MAX_TEXT);
        let count = r.u32()? as usize;
        if count > MAX_ENTRIES {
            return None;
        }
        let mut entries = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let timestamp_unix = r.u64()?;
            let kind = EntryKind::from_code(r.u8()?)?;
            let chain = r.text()?;
            let asset_ticker = r.text()?;
            let raw_units = r.u128()?;
            let decimals = r.u8()?;
            let fee_raw_units = r.u128()?;
            let fee_asset_ticker = r.text()?;
            let fee_decimals = r.u8()?;
            let valuation = match r.u8()? {
                0 => None,
                1 => Some(Valuation {
                    currency: r.text()?,
                    unit_rate_micros: r.u64()?,
                    total_cents: r.u64()?,
                    fee_cents: r.u64()?,
                    source: r.text()?,
                }),
                _ => return None,
            };
            let tx_reference = r.text()?;
            let counterparty = r.text()?;
            let swap_group = match r.u8()? {
                0 => None,
                1 => Some(r.take(32)?.try_into().ok()?),
                _ => return None,
            };
            let memo = r.text()?;
            entries.push(LedgerEntry {
                timestamp_unix,
                kind,
                chain,
                asset_ticker,
                raw_units,
                decimals,
                fee_raw_units,
                fee_asset_ticker,
                fee_decimals,
                valuation,
                tx_reference,
                counterparty,
                swap_group,
                memo,
            });
        }
        (r.pos == data.len()).then_some(Self { entries })
    }
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    // Cut over-long text at a character boundary rather than fail to record a payment.
    sealed::put_text(out, text, MAX_TEXT);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample(kind: EntryKind, valued: bool) -> LedgerEntry {
        LedgerEntry {
            timestamp_unix: 1_790_000_000,
            kind,
            chain: "base".into(),
            asset_ticker: "USDC".into(),
            raw_units: 12_500_000,
            decimals: 6,
            fee_raw_units: 21_000_000_000_000,
            fee_asset_ticker: "ETH".into(),
            fee_decimals: 18,
            valuation: valued.then(|| Valuation {
                currency: "AUD".into(),
                unit_rate_micros: 1_520_000,
                total_cents: 1900,
                fee_cents: 9,
                source: "Coinbase".into(),
            }),
            tx_reference: "0x61d8c11d".into(),
            counterparty: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed".into(),
            swap_group: (kind == EntryKind::SwapOut).then_some([9; 32]),
            memo: "Coffee, café ☕".into(),
        }
    }

    #[test]
    fn round_trips_encrypted() {
        let mut ledger = Ledger::default();
        ledger.push(sample(EntryKind::Sent, true)).unwrap();
        ledger.push(sample(EntryKind::SwapOut, false)).unwrap();
        ledger.push(sample(EntryKind::Received, true)).unwrap();
        let seed = [3u8; 32];
        let sealed = ledger.seal(&seed);
        assert_eq!(Ledger::open(&sealed, &seed).unwrap(), ledger);
        // Nothing readable is left in the file.
        assert!(!sealed.windows(4).any(|w| w == b"USDC"));
        // Deterministic for equal contents, different for different contents.
        assert_eq!(ledger.seal(&seed), sealed);
        let mut other = ledger.clone();
        other.push(sample(EntryKind::FeeOnly, false)).unwrap();
        assert_ne!(other.seal(&seed)[8..20], sealed[8..20]);
    }

    #[test]
    fn wrong_seed_or_any_change_is_refused() {
        let mut ledger = Ledger::default();
        ledger.push(sample(EntryKind::Sent, true)).unwrap();
        let sealed = ledger.seal(&[3u8; 32]);
        assert_eq!(
            Ledger::open(&sealed, &[4u8; 32]),
            Err(LedgerError::Unreadable)
        );
        for i in [0, 9, 25, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(Ledger::open(&bad, &[3u8; 32]), Err(LedgerError::Unreadable));
        }
        assert_eq!(
            Ledger::open(&sealed[..20], &[3u8; 32]),
            Err(LedgerError::Unreadable)
        );
    }

    #[test]
    fn files_survive_and_missing_is_empty() {
        let dir = std::env::temp_dir().join(format!("xcr-mc-ledger-{}", std::process::id()));
        let path = dir.join("wallet.xhistory");
        let seed = [5u8; 32];
        assert_eq!(Ledger::load(&path, &seed).unwrap(), Ledger::default());
        let mut ledger = Ledger::default();
        ledger.push(sample(EntryKind::Received, true)).unwrap();
        ledger.save(&path, &seed).unwrap();
        assert_eq!(Ledger::load(&path, &seed).unwrap(), ledger);
        // A file for another wallet is an error, not an empty history to overwrite.
        assert_eq!(
            Ledger::load(&path, &[6u8; 32]),
            Err(LedgerError::Unreadable)
        );
        assert!(ledger.contains("base", "0x61d8c11d", EntryKind::Received));
        assert!(!ledger.contains("base", "0x61d8c11d", EntryKind::Sent));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn long_text_is_cut_at_a_character() {
        let mut e = sample(EntryKind::Sent, false);
        e.memo = "é".repeat(2000);
        let mut ledger = Ledger::default();
        ledger.push(e).unwrap();
        let back = Ledger::open(&ledger.seal(&[1; 32]), &[1; 32]).unwrap();
        assert_eq!(back.entries()[0].memo, "é".repeat(1024));
    }
}
