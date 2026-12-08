// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Customers' receipts (`POST /api/receipt`), taken in a queue and opened on a background worker.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{sha256, zeroize_bytes};
use xcr_wallet::merchant::{ReceiptRow, accept_receipt};

/// The answer to every well-formed receipt, whatever happens to it next.
pub const QUEUED: &str = r#"{"accepted":true,"queued":true}"#;

/// The answer to a receipt that is not one.
pub const NOT_A_RECEIPT: &str =
    r#"{"accepted":false,"error":"That isn't a receipt (xcrreceipt1_…)."}"#;

const MAX_QUEUED: usize = 256;
const MAX_CODE_BYTES: usize = 16 * 1024;
const MAX_ATTEMPTS: u32 = 5;
const RETRY_STEP: Duration = Duration::from_secs(15);

enum Job {
    Receipt(String),
    Seed(Option<[u8; 32]>),
}

struct Pending {
    code: String,
    attempts: u32,
    due: Instant,
}

/// The receipt queue and its worker.
pub struct ReceiptDesk {
    jobs: Sender<Job>,
    accepted: Receiver<ReceiptRow>,
    book_lock: Arc<Mutex<()>>,
    seed_tag: Option<[u8; 32]>,
}

/// Whether a receipt body is worth queueing at all. Decided without the wallet's key, so the
/// answer does not depend on whether the wallet is locked.
pub fn well_formed(code: &str) -> bool {
    let code = code.trim();
    code.len() <= MAX_CODE_BYTES
        && code
            .strip_prefix("xcrreceipt1_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_graphic()))
}

impl ReceiptDesk {
    /// Starts the worker for the receipt book at `book`, checking payments with `node`.
    pub fn start(book: PathBuf, node: SocketAddr) -> Self {
        let (jobs, job_rx) = mpsc::channel();
        let (done_tx, accepted) = mpsc::channel();
        let book_lock = Arc::new(Mutex::new(()));
        let lock = Arc::clone(&book_lock);
        std::thread::spawn(move || work(&job_rx, &done_tx, &lock, &book, node));
        Self {
            jobs,
            accepted,
            book_lock,
            seed_tag: None,
        }
    }

    /// Queues a posted receipt and returns the answer: [`QUEUED`] for anything well formed,
    /// locked or not, full queue or not.
    pub fn submit(&self, code: &str) -> &'static str {
        if !well_formed(code) {
            return NOT_A_RECEIPT;
        }
        let _ = self.jobs.send(Job::Receipt(code.trim().to_owned()));
        QUEUED
    }

    /// Tells the worker the wallet's seed (`None`: locked) if it changed since the last call.
    pub fn set_seed(&mut self, seed: Option<&[u8; 32]>) {
        let tag = seed.map(|s| sha256(s));
        if tag != self.seed_tag {
            self.seed_tag = tag;
            let _ = self.jobs.send(Job::Seed(seed.copied()));
        }
    }

    /// The receipts the worker accepted since the last call.
    pub fn take_accepted(&self) -> Vec<ReceiptRow> {
        self.accepted.try_iter().collect()
    }

    /// Hold this while reading, changing and writing the receipt book.
    pub fn book_lock(&self) -> MutexGuard<'_, ()> {
        self.book_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn work(
    jobs: &Receiver<Job>,
    done: &Sender<ReceiptRow>,
    book_lock: &Mutex<()>,
    book: &std::path::Path,
    node: SocketAddr,
) {
    let mut seed: Option<[u8; 32]> = None;
    let mut queue: VecDeque<Pending> = VecDeque::new();
    loop {
        let now = Instant::now();
        let wait = match (&seed, queue.iter().map(|p| p.due).min()) {
            (Some(_), Some(due)) => due.saturating_duration_since(now),
            _ => Duration::from_secs(3_600),
        };
        match jobs.recv_timeout(wait) {
            Ok(Job::Receipt(code)) => {
                if queue.len() < MAX_QUEUED && !queue.iter().any(|p| p.code == code) {
                    queue.push_back(Pending {
                        code,
                        attempts: 0,
                        due: Instant::now(),
                    });
                }
            }
            Ok(Job::Seed(new)) => {
                if let Some(mut old) = seed.take() {
                    zeroize_bytes(&mut old);
                }
                seed = new;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let Some(s) = seed else { continue };
        let now = Instant::now();
        let Some(i) = queue.iter().position(|p| p.due <= now) else {
            continue;
        };
        let Some(mut p) = queue.remove(i) else {
            continue;
        };
        let result = {
            let _guard = book_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            accept_receipt(&s, &p.code, book, now_unix(), node)
        };
        match result {
            Ok(row) => {
                let _ = done.send(row);
            }
            Err(_) => {
                p.attempts += 1;
                if p.attempts < MAX_ATTEMPTS {
                    p.due = Instant::now() + RETRY_STEP * p.attempts;
                    queue.push_back(p);
                }
            }
        }
    }
    if let Some(mut s) = seed.take() {
        zeroize_bytes(&mut s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_receipt_codes_are_queued_and_the_answer_never_depends_on_the_lock() {
        assert!(well_formed("xcrreceipt1_00"));
        assert!(well_formed("  xcrreceipt1_abcDEF-_.~\n"));
        assert!(!well_formed("xcrreceipt1_"));
        assert!(!well_formed("hello"));
        assert!(!well_formed("xcrreceipt1_a b"));
        assert!(!well_formed(&format!(
            "xcrreceipt1_{}",
            "a".repeat(MAX_CODE_BYTES)
        )));

        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let dir = std::env::temp_dir().join(format!("xcr-pos-desk-{}", std::process::id()));
        let mut desk = ReceiptDesk::start(dir.join("w.receipts"), node);
        let locked = desk.submit("xcrreceipt1_00");
        desk.set_seed(Some(&[7u8; 32]));
        let unlocked = desk.submit("xcrreceipt1_00");
        assert_eq!(locked, unlocked);
        assert_eq!(locked, QUEUED);
        desk.set_seed(None);
        assert_eq!(desk.submit("not a receipt"), NOT_A_RECEIPT);
        std::thread::sleep(Duration::from_millis(200));
        assert!(desk.take_accepted().is_empty());
    }
}
