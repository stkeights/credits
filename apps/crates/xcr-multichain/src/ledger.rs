// SPDX-License-Identifier: Apache-2.0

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

use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::domain_hash;
use zeroize::Zeroize;

const MAGIC: [u8; 8] = *b"XCRXHST1";

/// Most entries kept. At twenty payments a day this is over thirteen years; entries are never
/// dropped to make room, because they are tax records.
pub const MAX_ENTRIES: usize = 100_000;

/// Text fields longer than this are refused when read, so a damaged file cannot ask for
/// unbounded memory.
const MAX_TEXT: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
        let io_err = |e: io::Error| LedgerError::Io(e.to_string());
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        fs::write(&tmp, self.seal(master_seed)).map_err(io_err)?;
        fs::rename(&tmp, path).map_err(io_err)
    }

    /// Encrypts the history. The nonce is derived from the key and the contents, so equal
    /// contents give equal files and a nonce is never used for two different plaintexts.
    pub fn seal(&self, master_seed: &[u8; 32]) -> Vec<u8> {
        let mut data = self.encode();
        let mut key = file_key(master_seed);
        let nonce_hash = domain_hash("XCR.MULTICHAIN.HISTORY_NONCE.V1", &[&key, &data]).0;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_hash[..12]);
        let tag = seal_in_place(&key, &nonce, &MAGIC, &mut data);
        key.zeroize();
        let mut out = Vec::with_capacity(8 + 12 + data.len() + 16);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&data);
        out.extend_from_slice(&tag);
        out
    }

    pub fn open(raw: &[u8], master_seed: &[u8; 32]) -> Result<Self, LedgerError> {
        if raw.len() < 8 + 12 + 16 || raw[..8] != MAGIC {
            return Err(LedgerError::Unreadable);
        }
        let nonce: [u8; 12] = raw[8..20].try_into().expect("12 bytes");
        let tag: [u8; 16] = raw[raw.len() - 16..].try_into().expect("16 bytes");
        let mut data = raw[20..raw.len() - 16].to_vec();
        let mut key = file_key(master_seed);
        let ok = open_in_place(&key, &nonce, &MAGIC, &mut data, &tag);
        key.zeroize();
        if !ok {
            return Err(LedgerError::Unreadable);
        }
        let out = Self::decode(&data).ok_or(LedgerError::Unreadable);
        data.zeroize();
        out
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
        let mut r = Reader { data, pos: 0 };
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

fn file_key(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.MULTICHAIN.HISTORY_KEY.V1", &[master_seed]).0
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    // Cut over-long text at a character boundary rather than fail to record a payment.
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&(end as u16).to_le_bytes());
    out.extend_from_slice(&text.as_bytes()[..end]);
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }

    fn text(&mut self) -> Option<String> {
        let len = u16::from_le_bytes(self.take(2)?.try_into().ok()?) as usize;
        if len > MAX_TEXT {
            return None;
        }
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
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
