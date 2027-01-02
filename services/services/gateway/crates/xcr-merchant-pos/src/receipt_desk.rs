// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Customers' receipts (`POST /api/receipt`), taken in a queue and opened on a background worker.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{ct_eq_slice, domain_hash, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::payment_receipts::{PaymentEvidence, PaymentReceipt};
use xcr_wallet::merchant::{ReceiptBook, ReceiptRecord, ReceiptRow};

/// The answer to every well-formed receipt, whatever happens to it next.
pub const QUEUED: &str = r#"{"accepted":true,"queued":true}"#;

/// The answer to a receipt that is not one.
pub const NOT_A_RECEIPT: &str =
    r#"{"accepted":false,"error":"That isn't a receipt (xcrreceipt1_…)."}"#;

const MAX_QUEUED: usize = 256;
const MAX_CODE_BYTES: usize = 16 * 1024;
const MAX_ATTEMPTS: u32 = 5;
const RETRY_STEP: Duration = Duration::from_secs(15);
const RPC_TIMEOUT: Duration = Duration::from_secs(4);

enum Job {
    Receipt(String),
    SeedChanged,
}

struct Pending {
    code: String,
    attempts: u32,
    due: Instant,
}

/// The receipt queue and its worker.
pub struct ReceiptDesk {
    jobs: SyncSender<Job>,
    accepted: Receiver<ReceiptRow>,
    book_lock: Arc<Mutex<()>>,
    shared_seed: Arc<Mutex<Option<[u8; 32]>>>,
    seed_tag: Option<[u8; 32]>,
}

const RECEIPT_DESK_SEED_DOMAIN: &str = "XCR.GW.RECEIPT_DESK_SEED.V1";

impl Drop for ReceiptDesk {
    fn drop(&mut self) {
        if let Some(mut old_tag) = self.seed_tag.take() {
            zeroize_bytes(&mut old_tag);
        }
        let mut guard = self
            .shared_seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut old) = guard.take() {
            zeroize_bytes(&mut old);
        }
    }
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
        let (jobs, job_rx) = mpsc::sync_channel(MAX_QUEUED);
        let (done_tx, accepted) = mpsc::channel();
        let book_lock = Arc::new(Mutex::new(()));
        let shared_seed = Arc::new(Mutex::new(None));
        let lock = Arc::clone(&book_lock);
        let worker_seed = Arc::clone(&shared_seed);
        std::thread::spawn(move || work(&job_rx, &done_tx, &lock, &worker_seed, &book, node));
        Self {
            jobs,
            accepted,
            book_lock,
            shared_seed,
            seed_tag: None,
        }
    }

    /// Queues a posted receipt and returns the answer: [`QUEUED`] for anything well formed,
    /// locked or not, full queue or not. Uses non-blocking bounded `try_send` so a flood of
    /// receipts never grows memory unboundedly or blocks the HTTP handler thread.
    pub fn submit(&self, code: &str) -> &'static str {
        if !well_formed(code) {
            return NOT_A_RECEIPT;
        }
        let _ = self.jobs.try_send(Job::Receipt(code.trim().to_owned()));
        QUEUED
    }

    /// Tells the worker the wallet's seed (`None`: locked) if it changed since the last call.
    /// Synchronously updates and zeroizes the shared seed slot so locking takes effect
    /// immediately even if the receipt channel is full.
    pub fn set_seed(&mut self, seed: Option<&[u8; 32]>) {
        let tag = seed.map(|s| domain_hash(RECEIPT_DESK_SEED_DOMAIN, &[s]).0);
        let unchanged = match (&tag, &self.seed_tag) {
            (Some(a), Some(b)) => ct_eq_slice(a, b),
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            if let Some(mut old_tag) = self.seed_tag.take() {
                zeroize_bytes(&mut old_tag);
            }
            self.seed_tag = tag;
            {
                let mut guard = self
                    .shared_seed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(mut old) = guard.take() {
                    zeroize_bytes(&mut old);
                }
                *guard = seed.copied();
            }
            let _ = self.jobs.try_send(Job::SeedChanged);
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

fn tx_is_final(tx_id: &Hash32, node: SocketAddr) -> Result<bool, ()> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery {
            query: tx_id.to_hex(),
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex,
            ..
        }) => Ok(target_hex == tx_id.to_hex()),
        Ok(_) => Ok(false),
        Err(_) => Err(()),
    }
}

enum ProcessOutcome {
    Accepted(ReceiptRow),
    /// Malformed payload, invalid ciphertext, wrong recipient, or cryptographic mismatch:
    /// permanent error — drop immediately without retries.
    DropPermanent,
    /// Payment not final yet or transient network/disk error: eligible for backoff retry.
    RetryTransient,
}

fn process_receipt(
    seed: &[u8; 32],
    shared_seed: &Mutex<Option<[u8; 32]>>,
    code: &str,
    book_lock: &Mutex<()>,
    book: &std::path::Path,
    node: SocketAddr,
) -> ProcessOutcome {
    // 1. Decrypt and validate cryptographically locally (no book_lock, no network).
    // Malformed or invalid-ciphertext receipts are dropped immediately with zero retries.
    let keys = xcr_sdk::stealth_keypair(seed);
    let Ok(receipt) = PaymentReceipt::open(code, &keys) else {
        return ProcessOutcome::DropPermanent;
    };
    let Ok(tx_id) = receipt.check_paid_to(&xcr_wallet::cli_chain(), &keys) else {
        return ProcessOutcome::DropPermanent;
    };

    // 2. Verify payment finality WITHOUT holding `book_lock` across UDP RPCs.
    let confirmed = match &receipt.payment {
        PaymentEvidence::Private { .. } => {
            let mut final_now = false;
            for attempt in 0..6 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(500));
                    let still_unlocked = shared_seed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_some();
                    if !still_unlocked {
                        return ProcessOutcome::RetryTransient;
                    }
                }
                match tx_is_final(&tx_id, node) {
                    Ok(true) => {
                        final_now = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(()) => return ProcessOutcome::RetryTransient,
                }
            }
            if !final_now {
                return ProcessOutcome::RetryTransient;
            }
            true
        }
        PaymentEvidence::Public { to, .. } => {
            if *to != xcr_wallet::key_change::resolve_active_account_for_seed(seed).0 {
                return ProcessOutcome::DropPermanent;
            }
            false
        }
    };

    // 3. Acquire `book_lock` strictly for local encrypted file read/modify/write.
    let _guard = book_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Ok(mut rb) = ReceiptBook::load(book, seed) else {
        return ProcessOutcome::RetryTransient;
    };
    if let Some(existing) = rb.find(&tx_id) {
        return ProcessOutcome::Accepted(existing.row());
    }
    let record = ReceiptRecord {
        receipt,
        received_unix: now_unix(),
        confirmed,
        refunded: Amount::ZERO,
        refund_tx: None,
    };
    let row = record.row();
    rb.records.push(record);
    if rb.save(book, seed).is_err() {
        return ProcessOutcome::RetryTransient;
    }
    ProcessOutcome::Accepted(row)
}

fn work(
    jobs: &Receiver<Job>,
    done: &Sender<ReceiptRow>,
    book_lock: &Mutex<()>,
    shared_seed: &Mutex<Option<[u8; 32]>>,
    book: &std::path::Path,
    node: SocketAddr,
) {
    let mut queue: VecDeque<Pending> = VecDeque::new();
    loop {
        let unlocked = shared_seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        let now = Instant::now();
        let wait = match (unlocked, queue.iter().map(|p| p.due).min()) {
            (true, Some(due)) => due.saturating_duration_since(now),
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
            Ok(Job::SeedChanged) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // Drain any additional buffered jobs so bounded channel stays clear.
        while let Ok(job) = jobs.try_recv() {
            if let Job::Receipt(code) = job
                && queue.len() < MAX_QUEUED
                && !queue.iter().any(|p| p.code == code)
            {
                queue.push_back(Pending {
                    code,
                    attempts: 0,
                    due: Instant::now(),
                });
            }
        }
        let mut s = {
            let guard = shared_seed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(seed) = *guard else {
                continue;
            };
            seed
        };
        let now = Instant::now();
        let Some(i) = queue.iter().position(|p| p.due <= now) else {
            zeroize_bytes(&mut s);
            continue;
        };
        let Some(mut p) = queue.remove(i) else {
            zeroize_bytes(&mut s);
            continue;
        };
        let outcome = process_receipt(&s, shared_seed, &p.code, book_lock, book, node);
        zeroize_bytes(&mut s);
        match outcome {
            ProcessOutcome::Accepted(row) => {
                let _ = done.send(row);
            }
            ProcessOutcome::DropPermanent => {}
            ProcessOutcome::RetryTransient => {
                p.attempts += 1;
                if p.attempts < MAX_ATTEMPTS {
                    p.due = Instant::now() + RETRY_STEP * p.attempts;
                    queue.push_back(p);
                }
            }
        }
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

    #[test]
    fn malformed_ciphertext_is_dropped_immediately_without_blocking_or_retrying() {
        let dir = std::env::temp_dir().join(format!("xcr-pos-drop-{}", std::process::id()));
        let book_lock = Mutex::new(());
        let seed = [9u8; 32];
        let shared_seed = Mutex::new(Some(seed));
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let t0 = Instant::now();
        let outcome = process_receipt(
            &seed,
            &shared_seed,
            "xcrreceipt1_invalid_ciphertext_garbage",
            &book_lock,
            &dir.join("w.receipts"),
            node,
        );
        assert!(matches!(outcome, ProcessOutcome::DropPermanent));
        assert!(t0.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn set_seed_tracks_domain_separated_tag_and_clears_on_lock() {
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let dir = std::env::temp_dir().join(format!("xcr-pos-seed-tag-{}", std::process::id()));
        let mut desk = ReceiptDesk::start(dir.join("w.receipts"), node);
        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];
        desk.set_seed(Some(&seed_a));
        assert_eq!(
            desk.seed_tag,
            Some(domain_hash(RECEIPT_DESK_SEED_DOMAIN, &[&seed_a]).0)
        );
        desk.set_seed(Some(&seed_b));
        assert_eq!(
            desk.seed_tag,
            Some(domain_hash(RECEIPT_DESK_SEED_DOMAIN, &[&seed_b]).0)
        );
        desk.set_seed(None);
        assert!(desk.seed_tag.is_none());
    }
}
