// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! What the public checkout answers from: everything paid towards each order and the newest
//! receipt for it, kept in memory.
//!
//! `GET /api/checkout-status` is public and polled by every open checkout. The wallet's history
//! and receipt book are read once when unlocked ([`CheckoutIndex::build`]), and the index is kept
//! up to date as payments are claimed and receipts accepted. A poll reads no file and answers the
//! same whether the wallet is locked or not.

use std::collections::BTreeMap;
use std::path::Path;

use xcr_sdk::EncryptedActivityLog;
use xcr_wallet::merchant::{ReceiptBook, ReceiptRow};

use crate::invoices::{is_valid_invoice_token, memo_invoice_token};

/// History kind of the network's claim fee on a payment received through a one-time address.
pub const CLAIM_FEE_KIND: &str = "claim fee";

/// The newest receipt for an order, as the checkout shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptSummary {
    pub id_hex: String,
    pub refundable: bool,
    received_unix: u64,
}

/// Payments and receipts by order, for the checkout.
#[derive(Debug, Default)]
pub struct CheckoutIndex {
    /// Bits paid in (received, and the claim fees the network took on the way), indexed by the
    /// exact canonical invoice token extracted from each payment's memo.
    paid_by_invoice: BTreeMap<String, u128>,
    /// The newest receipt for each invoice.
    receipts: BTreeMap<String, ReceiptSummary>,
}

impl CheckoutIndex {
    /// Reads the wallet's history and receipt book, once.
    pub fn build(history: &Path, receipts: &Path, seed: &[u8; 32]) -> Self {
        let mut index = Self::default();
        for e in EncryptedActivityLog::load(history, seed).entries() {
            index.record_payment(&e.kind, &e.memo, e.amount.bits());
        }
        match ReceiptBook::load(receipts, seed) {
            Ok(book) => {
                for row in book.rows() {
                    index.record_receipt(&row);
                }
            }
            Err(e) => {
                eprintln!("warning: could not load merchant receipt book for checkout index: {e}");
            }
        }
        index
    }

    /// Notes a history entry: only money paid in (`received` and the claim fee on it) counts,
    /// credited strictly to the exact invoice token (`memo_invoice_token`).
    pub fn record_payment(&mut self, kind: &str, memo: &str, bits: u128) {
        if (kind == "received" || kind == CLAIM_FEE_KIND)
            && let Some(token) = memo_invoice_token(memo)
        {
            let total = self.paid_by_invoice.entry(token.to_owned()).or_insert(0);
            *total = total.saturating_add(bits);
        }
    }

    /// What payers have paid towards `reference`, in bits: exact invoice-token match with no
    /// prefix collision.
    pub fn paid_towards(&self, reference: &str) -> u128 {
        if !is_valid_invoice_token(reference) {
            return 0;
        }
        self.paid_by_invoice.get(reference).copied().unwrap_or(0)
    }

    /// Notes a receipt the shop accepted (or refunded): the newest one per invoice is shown.
    pub fn record_receipt(&mut self, row: &ReceiptRow) {
        if row.invoice.is_empty() {
            return;
        }
        let summary = ReceiptSummary {
            id_hex: row.id.to_hex(),
            refundable: row.can_refund,
            received_unix: row.received_unix,
        };
        match self.receipts.get(&row.invoice) {
            Some(have)
                if have.received_unix > summary.received_unix && have.id_hex != summary.id_hex => {}
            _ => {
                self.receipts.insert(row.invoice.clone(), summary);
            }
        }
    }

    /// The newest receipt for `invoice`.
    pub fn receipt_for(&self, invoice: &str) -> Option<&ReceiptSummary> {
        self.receipts.get(invoice)
    }

    /// Takes the receipts from the book again (after a refund changed one).
    pub fn reload_receipts(&mut self, receipts: &Path, seed: &[u8; 32]) {
        self.receipts.clear();
        match ReceiptBook::load(receipts, seed) {
            Ok(book) => {
                for row in book.rows() {
                    self.record_receipt(&row);
                }
            }
            Err(e) => {
                eprintln!("warning: could not reload merchant receipt book: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cover_fee::paid_towards_reference;
    use xcr_primitives::Amount;

    #[test]
    fn the_index_counts_exactly_what_the_history_does() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-pos-checkout-index-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let history = dir.join("w.history");
        let seed = [9u8; 32];
        let entries: [(&str, u128, &str); 10] = [
            ("received", 9_990, "ORDER-1"),
            (CLAIM_FEE_KIND, 10, "ORDER-1"),
            ("received", 5, "ORDER-1: Coffee"),
            ("received", 7, "ORDER-1 (fee covered)"),
            ("received", 1, "ORDER-10"),
            ("received", 3, "ORDER-100: Tea"),
            ("sent", 5_000, "ORDER-1"),
            ("voucher_in", 50, "ORDER-1"),
            ("received", 11, "ORDER-1 (fee covered) extra"),
            ("received", 13, "A: B: c"),
        ];
        let mut live = CheckoutIndex::default();
        for (kind, bits, memo) in entries {
            EncryptedActivityLog::append_and_persist(
                &history,
                &seed,
                kind,
                Amount::from_bits(bits),
                "peer".to_owned(),
                memo,
            );
            live.record_payment(kind, memo, bits);
        }
        let built = CheckoutIndex::build(&history, &dir.join("none.receipts"), &seed);
        let log = EncryptedActivityLog::load(&history, &seed);
        for reference in [
            "ORDER-1",
            "ORDER-10",
            "ORDER-100",
            "ORDER-2",
            "A",
            "A: B",
            "",
            "ORDER",
        ] {
            let want = paid_towards_reference(&log, reference);
            assert_eq!(built.paid_towards(reference), want, "{reference}");
            assert_eq!(live.paid_towards(reference), want, "{reference}");
        }
        assert_eq!(built.paid_towards("ORDER-1"), 9_990 + 10 + 5 + 7);
        assert_eq!(built.paid_towards("A"), 13);
        assert_eq!(built.paid_towards("A: B"), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
