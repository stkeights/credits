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

//! The files a shop keeps: its travel-rule profile and its book of receipts.

use super::*;

pub(super) const TRAVEL_PROFILE_PURPOSE: &str = "XCR.TRAVEL_RULE.PROFILE.V1";
pub(super) const RECEIPT_BOOK_PURPOSE: &str = "XCR.RECEIPTS.BOOK.V1";

pub(super) fn wallet_tag(seed: &[u8; 32]) -> String {
    xcr_sdk::account_keypair(seed).address().short_hex()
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

    /// Loads an encrypted receipt book from `path`.
    ///
    /// Returns an empty book ONLY when `path` does not exist (`ErrorKind::NotFound`). All read,
    /// permission, decryption, and record-corruption errors are propagated so a damaged or
    /// locked receipt book is NEVER silently overwritten with an empty book (`H12`).
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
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

    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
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
