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

//! The files a shop keeps: its travel-rule profile and its book of receipts.

use super::*;

pub(super) const TRAVEL_PROFILE_PURPOSE: &str = "XCR.TRAVEL_RULE.PROFILE.V1";
pub(super) const RECEIPT_BOOK_PURPOSE: &str = "XCR.RECEIPTS.BOOK.V1";
const RECEIPT_BOOK_SEG_DOMAIN: &str = "XCR.RECEIPTS.BOOK.SEG.V1";
const RECEIPT_SEG_ADD: u8 = 0x01;
const RECEIPT_SEG_REFUND: u8 = 0x02;

fn receipt_book_seg_key(seed: &[u8; 32]) -> xcr_sdk::ZeroizingSeed {
    let mut key = xcr_crypto::domain_hash("XCR.RECEIPTS.BOOK.SEG_KEY.V1", &[seed]).0;
    let wrapped = xcr_sdk::ZeroizingSeed::new(key);
    xcr_sdk::wipe_bytes(&mut key);
    wrapped
}

fn encode_receipt_seg_add(id: &Hash32, r: &ReceiptRecord) -> Vec<u8> {
    let b = r.receipt.to_bytes();
    let mut out = Vec::with_capacity(1 + 32 + 4 + b.len() + 8 + 1 + 16 + 1 + 32);
    out.push(RECEIPT_SEG_ADD);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(&b);
    out.extend_from_slice(&r.received_unix.to_le_bytes());
    out.push(u8::from(r.confirmed));
    out.extend_from_slice(&r.refunded.bits().to_le_bytes());
    match r.refund_tx {
        Some(h) => {
            out.push(1);
            out.extend_from_slice(h.as_bytes());
        }
        None => out.push(0),
    }
    out
}

fn encode_receipt_seg_refund(id: &Hash32, refunded: Amount, refund_tx: Option<Hash32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 16 + 1 + 32);
    out.push(RECEIPT_SEG_REFUND);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&refunded.bits().to_le_bytes());
    match refund_tx {
        Some(h) => {
            out.push(1);
            out.extend_from_slice(h.as_bytes());
        }
        None => out.push(0),
    }
    out
}

fn decode_receipt_seg_add(body: &[u8]) -> Option<(Hash32, ReceiptRecord)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let s = body.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        Some(s)
    };
    let id = Hash32(take(&mut pos, 32)?.try_into().ok()?);
    let n = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    let receipt = PaymentReceipt::from_bytes(take(&mut pos, n)?).ok()?;
    let received_unix = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let confirmed_byte = take(&mut pos, 1)?[0];
    if confirmed_byte > 1 {
        return None;
    }
    let confirmed = confirmed_byte == 1;
    let refunded = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
    let refund_tx = match take(&mut pos, 1)?[0] {
        0 => None,
        1 => Some(Hash32(take(&mut pos, 32)?.try_into().ok()?)),
        _ => return None,
    };
    if pos != body.len() {
        return None;
    }
    Some((
        id,
        ReceiptRecord {
            receipt,
            received_unix,
            confirmed,
            refunded,
            refund_tx,
        },
    ))
}

fn decode_receipt_seg_refund(body: &[u8]) -> Option<(Hash32, Amount, Option<Hash32>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let s = body.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        Some(s)
    };
    let id = Hash32(take(&mut pos, 32)?.try_into().ok()?);
    let refunded = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
    let refund_tx = match take(&mut pos, 1)?[0] {
        0 => None,
        1 => Some(Hash32(take(&mut pos, 32)?.try_into().ok()?)),
        _ => return None,
    };
    if pos != body.len() {
        return None;
    }
    Some((id, refunded, refund_tx))
}

pub(super) fn wallet_tag(seed: &[u8; 32]) -> String {
    crate::helpers::active_account_for_seed(seed).0.short_hex()
}

/// Where the apps keep a wallet's own travel-rule details.
pub fn travel_profile_path(dir: &Path, seed: &[u8; 32]) -> PathBuf {
    dir.join(format!("travel-rule-{}.xcr", wallet_tag(seed)))
}

/// Where the apps keep a wallet's receipt book on one network.
pub fn receipt_book_path(dir: &Path, seed: &[u8; 32], network: &str) -> PathBuf {
    dir.join(format!("receipts-{network}-{}.xcr", wallet_tag(seed)))
}

pub fn load_travel_profile(dir: &Path, seed: &[u8; 32]) -> Option<TravelRuleParty> {
    let raw = xcr_sdk::owner_only::read_owner_only_file(&travel_profile_path(dir, seed)).ok()?;
    let mut plain = open_for_wallet(seed, TRAVEL_PROFILE_PURPOSE, &raw)?;
    let party = party_from_bytes(&plain);
    xcr_sdk::zeroize_vec(&mut plain);
    party
}

pub(super) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    xcr_sdk::owner_only::write_owner_only_file(path, bytes)
}

/// One receipt a shop holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRecord {
    pub receipt: PaymentReceipt,
    pub received_unix: u64,
    pub confirmed: bool,
    pub refunded: Amount,
    pub refund_tx: Option<Hash32>,
}

impl ReceiptRecord {
    pub fn row(&self) -> ReceiptRow {
        let r = &self.receipt;
        let (travel_rule, ivms101_json) = match &r.travel_rule {
            Some(t) => (
                format!(
                    "{} to {}",
                    t.originator.display_name(),
                    if t.beneficiary_vasp.is_empty() {
                        t.beneficiary.display_name()
                    } else {
                        t.beneficiary_vasp.clone()
                    }
                ),
                t.to_ivms101_json(),
            ),
            None => (String::new(), String::new()),
        };
        ReceiptRow {
            id: r.id(&crate::cli_chain()),
            invoice: r.invoice.clone(),
            amount: r.payment.amount(),
            received_unix: self.received_unix,
            payer: r.payment.payer().short_hex(),
            confirmed: self.confirmed,
            can_refund: r.return_address.is_some() && self.refunded.is_zero(),
            refunded: self.refunded,
            travel_rule,
            ivms101_json,
        }
    }
}

/// A shop's receipts, encrypted on disk with its wallet seed.
#[derive(Clone, Debug, Default)]
pub struct ReceiptBook {
    pub records: Vec<ReceiptRecord>,
}

impl ReceiptBook {
    /// Returns the persistent OS advisory-lock sidecar path for `path` (`<path>.lock`).
    pub fn lock_path(path: &Path) -> PathBuf {
        let mut lock_os = path.as_os_str().to_owned();
        lock_os.push(".lock");
        PathBuf::from(lock_os)
    }

    /// Acquires an exclusive OS lock on `<path>.lock` to serialize concurrent read-modify-write
    /// updates to the receipt book (`H12`). Hold the returned `File` until after `save()` completes.
    pub fn lock_file(path: &Path) -> io::Result<fs::File> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            xcr_sdk::owner_only::create_owner_only_dir(parent)?;
        }
        let lock = xcr_sdk::owner_only::open_or_create_lock_file(&Self::lock_path(path))?;
        lock.lock()?;
        Ok(lock)
    }

    fn open_segmented(path: &Path, seed: &[u8; 32]) -> io::Result<xcr_sdk::EncryptedSegmentedLog> {
        let key = receipt_book_seg_key(seed);
        xcr_sdk::EncryptedSegmentedLog::open(path, key.as_bytes(), RECEIPT_BOOK_SEG_DOMAIN)
    }

    /// Loads an encrypted receipt book from rolling `4 MiB` AEAD segments (`[S5-E7]`, `[S5-C3]`),
    /// falling back transparently to legacy monolithic `seal_for_wallet` files for backwards
    /// compatibility.
    ///
    /// Returns an empty book ONLY when neither segmented files nor a legacy file exist. All read,
    /// permission, decryption, and record-corruption errors are propagated so a damaged or
    /// locked receipt book is NEVER silently overwritten with an empty book (`H12`).
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        if xcr_sdk::EncryptedSegmentedLog::has_segments(path) {
            let log = Self::open_segmented(path, seed)?;
            let mut records: Vec<ReceiptRecord> = Vec::new();
            let mut id_to_idx: std::collections::HashMap<Hash32, usize> =
                std::collections::HashMap::new();
            for item in log.iter()? {
                let rec = item?;
                let (&tag, body) = rec.payload.split_first().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "empty receipt book record")
                })?;
                match tag {
                    RECEIPT_SEG_ADD => {
                        let (id, record) = decode_receipt_seg_add(body).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "receipt book segment contains a corrupted receipt record",
                            )
                        })?;
                        if let Some(&idx) = id_to_idx.get(&id) {
                            records[idx] = record;
                        } else {
                            let idx = records.len();
                            id_to_idx.insert(id, idx);
                            records.push(record);
                        }
                    }
                    RECEIPT_SEG_REFUND => {
                        let (id, refunded, refund_tx) = decode_receipt_seg_refund(body)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "receipt book segment contains a corrupted refund delta",
                                )
                            })?;
                        if let Some(&idx) = id_to_idx.get(&id) {
                            records[idx].refunded = refunded;
                            records[idx].refund_tx = refund_tx;
                        }
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unknown receipt book segment record tag",
                        ));
                    }
                }
            }
            return Ok(Self { records });
        }
        Self::load_legacy_monolithic(path, seed)
    }

    fn load_legacy_monolithic(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        let raw = match xcr_sdk::owner_only::read_owner_only_file(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let Some(mut plain) = open_for_wallet(seed, RECEIPT_BOOK_PURPOSE, &raw) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "couldn't decrypt receipt book (wrong wallet key or corrupted file)",
            ));
        };
        let mut records = Vec::new();
        let mut pos = 0usize;
        let parse_res: Result<(), io::Error> = (|| {
            let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
                let s = plain.get(*pos..pos.checked_add(n)?)?;
                *pos += n;
                Some(s)
            };
            while pos < plain.len() {
                let Some(rec) = (|| {
                    let n = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                    let receipt = PaymentReceipt::from_bytes(take(&mut pos, n)?).ok()?;
                    let received_unix = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
                    let confirmed_byte = take(&mut pos, 1)?[0];
                    if confirmed_byte > 1 {
                        return None;
                    }
                    let confirmed = confirmed_byte == 1;
                    let refunded = Amount::from_bits(u128::from_le_bytes(
                        take(&mut pos, 16)?.try_into().ok()?,
                    ));
                    let refund_tx = match take(&mut pos, 1)?[0] {
                        0 => None,
                        1 => Some(Hash32(take(&mut pos, 32)?.try_into().ok()?)),
                        _ => return None,
                    };
                    Some(ReceiptRecord {
                        receipt,
                        received_unix,
                        confirmed,
                        refunded,
                        refund_tx,
                    })
                })() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "receipt book contains a truncated or corrupted record",
                    ));
                };
                records.push(rec);
            }
            Ok(())
        })();
        xcr_sdk::zeroize_vec(&mut plain);
        parse_res?;
        Ok(Self { records })
    }

    fn ensure_migrated_to_segmented(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if !xcr_sdk::EncryptedSegmentedLog::has_segments(path) && path.exists() {
            let legacy = Self::load_legacy_monolithic(path, seed)?;
            legacy.save(path, seed)?;
        }
        Ok(())
    }

    /// `O(1)` append of a single receipt record into rolling `4 MiB` owner-only AEAD segments
    /// (zero rewriting of earlier receipts, eliminating the `16 MiB` brick and `O(N^2)` SSD write
    /// amplification; `[S5-E7]`, `[S5-C3]`). Auto-migrates legacy monolithic files on first write.
    pub fn append_record(
        path: &Path,
        seed: &[u8; 32],
        record: &ReceiptRecord,
    ) -> io::Result<Hash32> {
        Self::ensure_migrated_to_segmented(path, seed)?;
        let id = record.receipt.id(&crate::cli_chain());
        let mut payload = encode_receipt_seg_add(&id, record);
        let log = Self::open_segmented(path, seed)?;
        let res = log.append(&payload);
        xcr_sdk::zeroize_vec(&mut payload);
        res?;
        Ok(id)
    }

    /// `O(1)` append of a refund delta record (82 bytes) for `receipt_id` into rolling `4 MiB`
    /// AEAD segments without rewriting prior receipts (`[S5-C3]`).
    pub fn append_refund(
        path: &Path,
        seed: &[u8; 32],
        receipt_id: &Hash32,
        refunded: Amount,
        refund_tx: Option<Hash32>,
    ) -> io::Result<()> {
        Self::ensure_migrated_to_segmented(path, seed)?;
        let mut payload = encode_receipt_seg_refund(receipt_id, refunded, refund_tx);
        let log = Self::open_segmented(path, seed)?;
        let res = log.append(&payload);
        xcr_sdk::zeroize_vec(&mut payload);
        res?;
        Ok(())
    }

    /// Looks up a single receipt by `receipt_id` directly from segmented storage (skipping full
    /// `PaymentReceipt` deserialization for non-matching records; `[S5-C3]`).
    pub fn find_in_store(
        path: &Path,
        seed: &[u8; 32],
        receipt_id: &Hash32,
    ) -> io::Result<Option<ReceiptRecord>> {
        if !xcr_sdk::EncryptedSegmentedLog::has_segments(path) {
            return Ok(Self::load_legacy_monolithic(path, seed)?
                .find(receipt_id)
                .cloned());
        }
        let log = Self::open_segmented(path, seed)?;
        let mut matched: Option<ReceiptRecord> = None;
        for item in log.iter()? {
            let rec = item?;
            let Some((&tag, body)) = rec.payload.split_first() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty receipt book record",
                ));
            };
            if body.len() < 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated receipt book record id",
                ));
            }
            if &body[..32] != receipt_id.as_bytes() {
                continue;
            }
            match tag {
                RECEIPT_SEG_ADD => {
                    let (_, r) = decode_receipt_seg_add(body).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "receipt book segment contains a corrupted receipt record",
                        )
                    })?;
                    matched = Some(r);
                }
                RECEIPT_SEG_REFUND => {
                    let (_, refunded, refund_tx) =
                        decode_receipt_seg_refund(body).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "receipt book segment contains a corrupted refund delta",
                            )
                        })?;
                    if let Some(m) = matched.as_mut() {
                        m.refunded = refunded;
                        m.refund_tx = refund_tx;
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown receipt book segment record tag",
                    ));
                }
            }
        }
        Ok(matched)
    }

    /// Compacts all receipts and refund deltas in `path` into canonical `RECEIPT_SEG_ADD` records
    /// across rolling `4 MiB` segments, returning the number of retained receipts.
    pub fn compact(path: &Path, seed: &[u8; 32]) -> io::Result<usize> {
        let book = Self::load(path, seed)?;
        let count = book.records.len();
        book.save(path, seed)?;
        Ok(count)
    }

    /// Crash-safely writes the receipt book across rolling `4 MiB` owner-only AEAD segments
    /// (supporting arbitrarily large books well beyond `16 MiB`; `[S5-E7]`, `[S5-C3]`) without
    /// EVER truncating the existing generation to zero bytes before the replacement records are
    /// durably fsynced on disk, then removes any superseded legacy monolithic file.
    ///
    /// Protocol (atomic non-overlapping generation-manifest swap):
    /// 1. When `self.records` is non-empty, durably append all canonical `RECEIPT_SEG_ADD` records
    ///    first (`append_batch` fsyncs every written segment), recording their exact monotonic
    ///    sequence numbers `written_seqs`.
    /// 2. If prior records existed, invoke `compact_with_filter` keeping ONLY `written_seqs`, which
    ///    writes fresh non-overlapping segment IDs, fsyncs them + parent dir, atomically swaps
    ///    `.seg.idx` via `xcr_secrets::write_owner_only_file` (temp + fsync + write-through rename),
    ///    and ONLY THEN unlinks superseded old segments.
    /// 3. If `self.records` is empty, atomically swap to an empty generation manifest via
    ///    `compact_with_filter(|_| false)`.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        let chain = crate::cli_chain();
        let had_existing_segments = xcr_sdk::EncryptedSegmentedLog::has_segments(path);
        let log = Self::open_segmented(path, seed)?;
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(self.records.len());
        for r in &self.records {
            let id = r.receipt.id(&chain);
            payloads.push(encode_receipt_seg_add(&id, r));
        }
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let write_res: io::Result<()> = if refs.is_empty() {
            if had_existing_segments {
                let _ = log.compact_with_filter(|_| false)?;
            }
            Ok(())
        } else {
            let written_seqs = log.append_batch(&refs)?;
            if had_existing_segments {
                let keep_set: std::collections::BTreeSet<u64> = written_seqs.into_iter().collect();
                let _ = log.compact_with_filter(|rec| keep_set.contains(&rec.seq))?;
            }
            Ok(())
        };
        for p in &mut payloads {
            xcr_sdk::zeroize_vec(p);
        }
        write_res?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Legacy monolithic writer retained for migration tests.
    #[cfg(test)]
    pub(super) fn save_legacy_monolithic(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        let mut plain = Vec::new();
        for r in &self.records {
            let b = r.receipt.to_bytes();
            plain.extend_from_slice(&(b.len() as u32).to_le_bytes());
            plain.extend_from_slice(&b);
            plain.extend_from_slice(&r.received_unix.to_le_bytes());
            plain.push(u8::from(r.confirmed));
            plain.extend_from_slice(&r.refunded.bits().to_le_bytes());
            match r.refund_tx {
                Some(h) => {
                    plain.push(1);
                    plain.extend_from_slice(h.as_bytes());
                }
                None => plain.push(0),
            }
        }
        let mut seal_entropy = xcr_crypto::os_random_32();
        let sealed = seal_for_wallet(seed, RECEIPT_BOOK_PURPOSE, &plain, seal_entropy);
        xcr_sdk::wipe_bytes(&mut seal_entropy);
        xcr_sdk::zeroize_vec(&mut plain);
        write_private(path, &sealed)
    }

    /// Builds an `O(1)` lookup index mapping `receipt_id -> index` in `self.records` (`[S5-C3]`).
    pub fn id_index(&self) -> std::collections::HashMap<Hash32, usize> {
        let chain = crate::cli_chain();
        let mut idx = std::collections::HashMap::with_capacity(self.records.len());
        for (i, r) in self.records.iter().enumerate() {
            idx.insert(r.receipt.id(&chain), i);
        }
        idx
    }

    /// Newest first.
    pub fn rows(&self) -> Vec<ReceiptRow> {
        let mut rows: Vec<ReceiptRow> = self.records.iter().map(ReceiptRecord::row).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.received_unix));
        rows
    }

    pub fn find(&self, id: &Hash32) -> Option<&ReceiptRecord> {
        self.records
            .iter()
            .find(|r| r.receipt.id(&crate::cli_chain()) == *id)
    }

    /// The newest receipt for an invoice reference.
    pub fn find_invoice(&self, invoice: &str) -> Option<&ReceiptRecord> {
        self.records
            .iter()
            .filter(|r| !invoice.is_empty() && r.receipt.invoice == invoice)
            .max_by_key(|r| r.received_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::payment_receipts::{PaymentEvidence, PaymentReceipt, ReturnAddress};

    #[test]
    fn receipt_book_save_atomically_replaces_without_zero_record_truncation() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_receipt_book_atomic_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipts.xcr");
        let seed = [0x61; 32];
        let to = crate::helpers::active_account_for_seed(&seed).0;
        let customer = xcr_sdk::stealth_keypair(&seed);
        let mk_rec = |inv: &str, amt_bits: u128, ts: u64| ReceiptRecord {
            receipt: PaymentReceipt {
                created_unix: ts,
                invoice: inv.to_owned(),
                payment: PaymentEvidence::Public {
                    from: to,
                    to,
                    amount: Amount::from_bits(amt_bits),
                    tx_id: Hash32(xcr_crypto::sha256(inv.as_bytes())),
                },
                iso20022: None,
                travel_rule: None,
                return_address: ReturnAddress::new(&customer.meta_address(), [2; 32], "Refund"),
            },
            received_unix: ts,
            confirmed: true,
            refunded: Amount::ZERO,
            refund_tx: None,
        };

        let mut book = ReceiptBook {
            records: vec![mk_rec("INV-1", 10_000, 100), mk_rec("INV-2", 20_000, 200)],
        };
        book.save(&path, &seed).unwrap();
        let reloaded1 = ReceiptBook::load(&path, &seed).unwrap();
        assert_eq!(reloaded1.records.len(), 2);
        assert!(reloaded1.find_invoice("INV-1").is_some());
        assert!(reloaded1.find_invoice("INV-2").is_some());

        // Overwrite with updated records (simulating refund update + new receipt): must atomically
        // append new generation then swap manifest without ever wiping to 0 records first.
        book.records[0].refunded = Amount::from_bits(5_000);
        book.records.push(mk_rec("INV-3", 30_000, 300));
        book.save(&path, &seed).unwrap();
        let reloaded2 = ReceiptBook::load(&path, &seed).unwrap();
        assert_eq!(reloaded2.records.len(), 3);
        assert_eq!(
            reloaded2.find_invoice("INV-1").unwrap().refunded,
            Amount::from_bits(5_000)
        );
        assert!(reloaded2.find_invoice("INV-3").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
