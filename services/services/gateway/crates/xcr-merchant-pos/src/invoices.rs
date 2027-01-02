// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! The shop's open invoices: the price of each order, as the shop set it.
//!
//! A price gets here only from the shop: a checkout intent its server signed
//! ([`crate::CheckoutIntent`], on the public listener), or the shop's own operator terminal.
//! An invoice is never changed once it is here.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// Invoices kept at once.
const MAX_INVOICES: usize = 8_192;
/// How long an invoice is kept after its intent expires, so a checkout paid at the last moment
/// can still see it settle.
const KEEP_AFTER_EXPIRY_SECS: u64 = 86_400;
/// How long an invoice with no expiry (made at the shop's own terminal) is kept.
const KEEP_UNDATED_SECS: u64 = 30 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Invoice {
    expected_bits: u128,
    expires_unix: Option<u64>,
    created_unix: u64,
}

impl Invoice {
    fn stale(&self, now_unix: u64) -> bool {
        match self.expires_unix {
            Some(e) => now_unix > e.saturating_add(KEEP_AFTER_EXPIRY_SECS),
            None => now_unix > self.created_unix.saturating_add(KEEP_UNDATED_SECS),
        }
    }
}

/// The book of open invoices.
#[derive(Debug, Default)]
pub struct Invoices {
    map: BTreeMap<String, Invoice>,
    path: Option<PathBuf>,
}

/// True if `invoice` is a valid unambiguous invoice token (1..=128 printable chars without `:`
/// or `" (fee covered)"`, so `<invoice>: <memo>` never collides across invoices).
pub fn is_valid_invoice_token(invoice: &str) -> bool {
    !invoice.is_empty()
        && invoice.len() <= 128
        && !invoice.contains(':')
        && !invoice.contains(" (fee covered)")
        && !invoice.chars().any(char::is_control)
}

/// Extracts the exact unambiguous invoice token named by a payment `memo`:
/// - `<token> (fee covered)` -> `<token>` (when `<token>` is a valid invoice token)
/// - `<token>: <user_memo>` -> `<token>` (before the first `": "`)
/// - `<token>` -> `<token>`
pub fn memo_invoice_token(memo: &str) -> Option<&str> {
    if memo.is_empty() {
        return None;
    }
    if let Some(base) = memo.strip_suffix(" (fee covered)") {
        return is_valid_invoice_token(base).then_some(base);
    }
    let token = memo.split_once(": ").map_or(memo, |(tok, _)| tok);
    is_valid_invoice_token(token).then_some(token)
}

impl Invoices {
    /// Loads open invoices durably persisted at `path` (if present), pruning stale entries.
    pub fn open(path: PathBuf, now_unix: u64) -> Self {
        let mut map = BTreeMap::new();
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                let mut f = line.splitn(4, '\t');
                let (Some(bits_s), Some(exp_s), Some(created_s), Some(token)) =
                    (f.next(), f.next(), f.next(), f.next())
                else {
                    continue;
                };
                let Ok(expected_bits) = bits_s.parse::<u128>() else {
                    continue;
                };
                if expected_bits == 0 || !is_valid_invoice_token(token) {
                    continue;
                }
                let expires_unix = if exp_s == "-" {
                    None
                } else {
                    let Ok(e) = exp_s.parse::<u64>() else {
                        continue;
                    };
                    Some(e)
                };
                let Ok(created_unix) = created_s.parse::<u64>() else {
                    continue;
                };
                let inv = Invoice {
                    expected_bits,
                    expires_unix,
                    created_unix,
                };
                if !inv.stale(now_unix) && map.len() < MAX_INVOICES {
                    map.entry(token.to_owned()).or_insert(inv);
                }
            }
        }
        Self {
            map,
            path: Some(path),
        }
    }

    fn save(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let mut text = String::new();
        for (token, inv) in &self.map {
            let exp = inv
                .expires_unix
                .map_or_else(|| String::from("-"), |e| e.to_string());
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                inv.expected_bits, exp, inv.created_unix, token
            ));
        }
        if let Err(e) = xcr_sdk::owner_only::write_owner_only_file(path, text.as_bytes())
            && let Err(e2) = crate::outbox::write_durably(path, text.as_bytes())
        {
            eprintln!(
                "open invoices {}: could not be saved: {e} ({e2})",
                path.display()
            );
        }
    }

    /// Opens `invoice` at `expected_bits`. Opening it again at the same price changes nothing
    /// (a checkout page may ask twice); at another price it is refused.
    pub fn register(
        &mut self,
        invoice: &str,
        expected_bits: u128,
        expires_unix: Option<u64>,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if !is_valid_invoice_token(invoice) || expected_bits == 0 {
            return Err(
                "an invoice needs a valid token of 1 to 128 characters (without ':' or ' (fee covered)') and a price",
            );
        }
        if let Some(existing) = self.map.get(invoice) {
            return if existing.expected_bits == expected_bits {
                Ok(())
            } else {
                Err(
                    "that invoice already exists at another price; an invoice's price never changes",
                )
            };
        }
        if self.map.len() >= MAX_INVOICES {
            self.map.retain(|_, inv| !inv.stale(now_unix));
        }
        if self.map.len() >= MAX_INVOICES {
            return Err("too many open invoices; try again later");
        }
        self.map.insert(
            invoice.to_owned(),
            Invoice {
                expected_bits,
                expires_unix,
                created_unix: now_unix,
            },
        );
        self.save();
        Ok(())
    }

    /// The price of `invoice`, if it is open.
    pub fn expected(&self, invoice: &str) -> Option<u128> {
        self.map.get(invoice).map(|i| i.expected_bits)
    }

    /// The open invoice a payment's memo names, with its price. Wallets write the reference
    /// alone, as `<reference>: <memo>`, or this gateway as `<reference> (fee covered)`.
    pub fn named_by(&self, memo: &str) -> Option<(&str, u128)> {
        let token = memo_invoice_token(memo)?;
        self.map
            .get_key_value(token)
            .map(|(k, v)| (k.as_str(), v.expected_bits))
    }
}

/// The order a payment's memo names, for a webhook when the gateway has no intent for it: the
/// exact invoice token up to `": "`, or without `" (fee covered)"`.
pub fn reference_of(memo: &str) -> Option<String> {
    memo_invoice_token(memo).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invoice_is_never_reopened_at_another_price() {
        let mut book = Invoices::default();
        book.register("ORDER-1", 4_950_000, Some(2_000), 1_000)
            .unwrap();
        assert_eq!(
            book.register("ORDER-1", 4_950_000, Some(2_000), 1_001),
            Ok(())
        );
        assert!(book.register("ORDER-1", 1, Some(2_000), 1_002).is_err());
        assert!(book.register("ORDER-1", 0, None, 1_002).is_err());
        assert_eq!(book.expected("ORDER-1"), Some(4_950_000));
        assert_eq!(book.expected("ORDER-2"), None);
    }

    #[test]
    fn a_full_book_drops_only_stale_invoices() {
        let mut book = Invoices::default();
        for i in 0..MAX_INVOICES {
            book.register(&format!("INV-{i}"), 10, Some(100), 0)
                .unwrap();
        }
        assert!(book.register("NEW-1", 10, Some(500), 50).is_err());
        assert_eq!(book.expected("INV-0"), Some(10));
        let later = 100 + KEEP_AFTER_EXPIRY_SECS + 1;
        book.register("NEW-1", 10, Some(later + 100), later)
            .unwrap();
        assert_eq!(book.expected("INV-0"), None);
        assert_eq!(book.expected("NEW-1"), Some(10));
    }

    #[test]
    fn a_memo_names_the_invoice_it_was_paid_for() {
        let mut book = Invoices::default();
        book.register("ORDER-1", 5, None, 0).unwrap();
        assert!(book.register("ORDER-1: SUB", 7, None, 0).is_err());
        assert_eq!(book.named_by("ORDER-1"), Some(("ORDER-1", 5)));
        assert_eq!(book.named_by("ORDER-1: Coffee"), Some(("ORDER-1", 5)));
        assert_eq!(
            book.named_by("ORDER-1: Coffee: Oat milk"),
            Some(("ORDER-1", 5))
        );
        assert_eq!(book.named_by("ORDER-1 (fee covered)"), Some(("ORDER-1", 5)));
        assert_eq!(book.named_by("ORDER-10"), None);
        assert_eq!(book.named_by(""), None);
        assert_eq!(reference_of("ORDER-9: Tea").as_deref(), Some("ORDER-9"));
        assert_eq!(
            reference_of("ORDER-9 (fee covered)").as_deref(),
            Some("ORDER-9")
        );
        assert_eq!(reference_of(""), None);
    }

    #[test]
    fn open_invoices_persist_durably_across_restarts() {
        let dir = std::env::temp_dir().join(format!("xcr-invoices-persist-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let path = dir.join("shop.invoices");

        let mut book = Invoices::open(path.clone(), 1_000);
        book.register("ORDER-A", 4_950_000, Some(2_000), 1_000)
            .unwrap();
        book.register("ORDER-B", 1_000_000, None, 1_000).unwrap();
        drop(book);

        let reloaded = Invoices::open(path.clone(), 1_500);
        assert_eq!(reloaded.expected("ORDER-A"), Some(4_950_000));
        assert_eq!(reloaded.expected("ORDER-B"), Some(1_000_000));

        // Stale dated invoice is pruned on reload; undated invoice stays within 30 days.
        let later = 2_000 + KEEP_AFTER_EXPIRY_SECS + 10;
        let reloaded_late = Invoices::open(path, later);
        assert_eq!(reloaded_late.expected("ORDER-A"), None);
        assert_eq!(reloaded_late.expected("ORDER-B"), Some(1_000_000));
        let _ = fs::remove_dir_all(&dir);
    }
}
