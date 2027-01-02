// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! **Webhook outbox**: durable 3-day retry queue sealed with ChaCha20-Poly1305 (`outbox.rs`).

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::Duration;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{domain_hash, os_random_fill, zeroize_bytes};

use crate::hmac::hmac_sha256;
use crate::hmac_webhook::{
    DeliveryError, PaymentEvent, new_event_id, now_unix, payment_event_json, send_signed_webhook,
};

/// How long the gateway keeps trying to deliver one event: 3 days.
pub const DELIVERY_WINDOW_SECS: u64 = 3 * 86_400;

/// The wait after the first failed delivery: 30 seconds.
pub const FIRST_RETRY_SECS: u64 = 30;

/// The longest wait between two deliveries of one event: 6 hours.
pub const MAX_RETRY_SECS: u64 = 6 * 3_600;

/// The most events kept waiting.
pub const MAX_PENDING: usize = 10_000;

const FILE_MAGIC_V1: [u8; 8] = *b"XCRWHQ01";
const FILE_MAGIC_V2: [u8; 8] = *b"XCRWHQ02";
const SALT_LEN: usize = 24;
const OUTBOX_SUBKEY_DOMAIN: &str = "XCR.GW.OUTBOX_SUBKEY.V2";

/// How long to wait after `failures` failed deliveries in a row (`failures` >= 1).
pub fn retry_delay(failures: u32) -> u64 {
    FIRST_RETRY_SECS
        .saturating_mul(4u64.saturating_pow(failures.saturating_sub(1)))
        .min(MAX_RETRY_SECS)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    id: String,
    body: String,
    created: u64,
    failures: u32,
    next_at: u64,
}

#[derive(Debug, Default)]
struct State {
    pending: VecDeque<Pending>,
    unreachable: u32,
    paused_until: u64,
    kicked: bool,
}

struct Inner {
    url: String,
    secret: String,
    path: Option<PathBuf>,
    state: Mutex<State>,
    wake: Condvar,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.secret).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

/// The gateway's queue of webhook deliveries. Cloning it shares the same queue.
#[derive(Clone)]
pub struct WebhookOutbox {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for WebhookOutbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookOutbox")
            .field("url", &self.inner.url)
            .field("secret", &"<redacted>")
            .field("path", &self.inner.path)
            .finish()
    }
}

impl WebhookOutbox {
    pub fn open(url: &str, secret: &str, path: Option<PathBuf>) -> Self {
        let pending = path
            .as_deref()
            .map(|p| load_or_set_aside(p, secret))
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                url: url.trim().to_owned(),
                secret: secret.to_owned(),
                path,
                state: Mutex::new(State {
                    pending,
                    kicked: true,
                    ..State::default()
                }),
                wake: Condvar::new(),
            }),
        }
    }

    pub fn start(url: &str, secret: &str, path: Option<PathBuf>) -> io::Result<Self> {
        let outbox = Self::open(url, secret, path);
        let weak = Arc::downgrade(&outbox.inner);
        thread::Builder::new()
            .name("xcr-webhook-outbox".into())
            .spawn(move || worker(weak))?;
        Ok(outbox)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn enqueue(&self, event: &PaymentEvent) -> String {
        let now = now_unix();
        let id = new_event_id();
        let body = payment_event_json(event, now, &id);
        let mut st = self.lock();
        st.pending.push_back(Pending {
            id: id.clone(),
            body,
            created: now,
            failures: 0,
            next_at: now,
        });
        while st.pending.len() > MAX_PENDING {
            if let Some(old) = st.pending.pop_front() {
                eprintln!(
                    "webhook {}: dropped undelivered, the queue holds at most {MAX_PENDING} events",
                    old.id
                );
            }
        }
        self.save(&st);
        st.kicked = true;
        drop(st);
        self.inner.wake.notify_all();
        id
    }

    pub fn pending_ids(&self) -> Vec<String> {
        self.lock().pending.iter().map(|p| p.id.clone()).collect()
    }

    pub fn next_due(&self) -> Option<u64> {
        let st = self.lock();
        let next = st.pending.iter().map(|p| p.next_at).min()?;
        Some(next.max(st.paused_until))
    }

    pub fn deliver_due(&self, now: u64) -> usize {
        let mut delivered = 0;
        let mut changed = self.drop_expired(now);
        loop {
            let (id, body) = {
                let st = self.lock();
                if st.paused_until > now {
                    break;
                }
                match st.pending.iter().find(|p| p.next_at <= now) {
                    Some(p) => (p.id.clone(), p.body.clone()),
                    None => break,
                }
            };
            let outcome = send_signed_webhook(&self.inner.url, &self.inner.secret, &body);
            let mut st = self.lock();
            changed = true;
            match outcome {
                Ok(_) => {
                    st.pending.retain(|p| p.id != id);
                    st.unreachable = 0;
                    st.paused_until = 0;
                    delivered += 1;
                }
                Err(e) => {
                    if let Some(p) = st.pending.iter_mut().find(|p| p.id == id) {
                        p.failures = p.failures.saturating_add(1);
                        p.next_at = now.saturating_add(retry_delay(p.failures));
                        eprintln!(
                            "webhook {id}: delivery {} failed ({e}); trying again in {} s",
                            p.failures,
                            p.next_at - now
                        );
                    }
                    if let DeliveryError::Transport(_) = e {
                        st.unreachable = st.unreachable.saturating_add(1);
                        st.paused_until = now.saturating_add(retry_delay(st.unreachable));
                        break;
                    }
                }
            }
        }
        if changed {
            let st = self.lock();
            self.save(&st);
        }
        delivered
    }

    fn drop_expired(&self, now: u64) -> bool {
        let mut st = self.lock();
        let before = st.pending.len();
        st.pending.retain(|p| {
            let keep = now < p.created.saturating_add(DELIVERY_WINDOW_SECS);
            if !keep {
                eprintln!(
                    "webhook {}: not delivered after {} attempts in 3 days; giving up (the payment is still in the wallet's history and /api/checkout-status)",
                    p.id, p.failures
                );
            }
            keep
        });
        st.pending.len() != before
    }

    fn save(&self, st: &State) {
        let Some(path) = self.inner.path.as_deref() else {
            return;
        };
        let text: String = st
            .pending
            .iter()
            .map(|p| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    p.id, p.created, p.failures, p.next_at, p.body
                )
            })
            .collect();
        if let Err(e) = write_durably(path, &seal(&self.inner.secret, text.into_bytes())) {
            eprintln!("webhook queue {}: could not be saved: {e}", path.display());
        }
    }
}

fn worker(weak: Weak<Inner>) {
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let outbox = WebhookOutbox { inner };
        outbox.deliver_due(now_unix());
        let wait = outbox
            .next_due()
            .map_or(60, |t| t.saturating_sub(now_unix()))
            .clamp(1, 60);
        let st = outbox.lock();
        let mut st = if st.kicked {
            st
        } else {
            outbox
                .inner
                .wake
                .wait_timeout(st, Duration::from_secs(wait))
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0)
        };
        st.kicked = false;
    }
}

fn queue_key(secret: &str) -> [u8; 32] {
    hmac_sha256(secret.as_bytes(), b"xcr-webhook-outbox.v1")
}

fn derive_v2_subkey(master_key: &[u8; 32], salt: &[u8; SALT_LEN]) -> [u8; 32] {
    domain_hash(OUTBOX_SUBKEY_DOMAIN, &[master_key, salt]).0
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn random_nonzero_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    loop {
        os_random_fill(&mut out);
        if !is_all_zero(&out) {
            return out;
        }
    }
}

fn v2_aad(salt: &[u8; SALT_LEN]) -> [u8; 8 + SALT_LEN] {
    let mut aad = [0u8; 8 + SALT_LEN];
    aad[..8].copy_from_slice(&FILE_MAGIC_V2);
    aad[8..].copy_from_slice(salt);
    aad
}

fn seal(secret: &str, mut data: Vec<u8>) -> Vec<u8> {
    let mut master = queue_key(secret);
    let salt: [u8; SALT_LEN] = random_nonzero_bytes();
    let nonce: [u8; 12] = random_nonzero_bytes();
    let mut subkey = derive_v2_subkey(&master, &salt);
    zeroize_bytes(&mut master);
    let aad = v2_aad(&salt);
    let tag = seal_in_place(&subkey, &nonce, &aad, &mut data);
    zeroize_bytes(&mut subkey);
    let mut out = Vec::with_capacity(8 + SALT_LEN + 12 + data.len() + 16);
    out.extend_from_slice(&FILE_MAGIC_V2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&data);
    out.extend_from_slice(&tag);
    out
}

fn open_sealed(secret: &str, raw: &[u8]) -> Option<VecDeque<Pending>> {
    let data = if raw.len() >= 8 + SALT_LEN + 12 + 16 && raw[..8] == FILE_MAGIC_V2 {
        let salt: [u8; SALT_LEN] = raw[8..8 + SALT_LEN].try_into().ok()?;
        let nonce: [u8; 12] = raw[8 + SALT_LEN..8 + SALT_LEN + 12].try_into().ok()?;
        if is_all_zero(&salt) || is_all_zero(&nonce) {
            return None;
        }
        let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
        let mut data = raw[8 + SALT_LEN + 12..raw.len() - 16].to_vec();
        let mut master = queue_key(secret);
        let mut subkey = derive_v2_subkey(&master, &salt);
        zeroize_bytes(&mut master);
        let aad = v2_aad(&salt);
        let ok = open_in_place(&subkey, &nonce, &aad, &mut data, &tag);
        zeroize_bytes(&mut subkey);
        if !ok {
            zeroize_bytes(&mut data);
            return None;
        }
        data
    } else if raw.len() >= 8 + 12 + 16 && raw[..8] == FILE_MAGIC_V1 {
        let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
        if is_all_zero(&nonce) {
            return None;
        }
        let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
        let mut data = raw[20..raw.len() - 16].to_vec();
        let mut key = queue_key(secret);
        let ok = open_in_place(&key, &nonce, &FILE_MAGIC_V1, &mut data, &tag);
        zeroize_bytes(&mut key);
        if !ok {
            zeroize_bytes(&mut data);
            return None;
        }
        data
    } else {
        return None;
    };
    let text = match String::from_utf8(data) {
        Ok(s) => s,
        Err(e) => {
            let mut bad = e.into_bytes();
            zeroize_bytes(&mut bad);
            return None;
        }
    };
    text.lines()
        .map(|line| {
            let mut f = line.splitn(5, '\t');
            Some(Pending {
                id: f.next()?.to_owned(),
                created: f.next()?.parse().ok()?,
                failures: f.next()?.parse().ok()?,
                next_at: f.next()?.parse().ok()?,
                body: f.next()?.to_owned(),
            })
        })
        .collect()
}

fn load_or_set_aside(path: &Path, secret: &str) -> VecDeque<Pending> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return VecDeque::new(),
        Err(e) => {
            eprintln!("webhook queue {}: could not be read: {e}", path.display());
            return VecDeque::new();
        }
    };
    if let Some(pending) = open_sealed(secret, &raw) {
        return pending;
    }
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unreadable-{}", now_unix()));
    let aside = PathBuf::from(aside);
    eprintln!(
        "webhook queue {}: cannot be opened with this webhook secret (was it changed?); moved to {} and starting empty",
        path.display(),
        aside.display()
    );
    let _ = fs::rename(path, &aside);
    VecDeque::new()
}

pub fn write_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = dir {
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use xcr_primitives::Amount;

    fn event() -> PaymentEvent {
        PaymentEvent {
            invoice: Some(String::from("ORDER-7")),
            expected_bits: Some(1_000_000),
            received_bits: 1_000_000,
            amount: Amount::from_chips(100).unwrap(),
            from: String::from("address:payer"),
            memo: String::from("ORDER-7: tea\twith\nnewlines"),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-webhook-outbox-{name}-{}-{}",
            std::process::id(),
            new_event_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn receiver(codes: Vec<u16>) -> (String, thread::JoinHandle<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hooks/xcr", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut got = Vec::new();
            for code in codes {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = sock.write_all(
                    format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                );
                let (head, body) = raw.split_once("\r\n\r\n").unwrap();
                let sig = head
                    .lines()
                    .find_map(|l| l.strip_prefix("X-XCR-Signature: "))
                    .unwrap()
                    .to_owned();
                got.push((sig, body.to_owned()));
            }
            got
        });
        (url, handle)
    }

    #[test]
    fn retries_follow_the_schedule() {
        assert_eq!(retry_delay(1), 30);
        assert_eq!(retry_delay(2), 120);
        assert_eq!(retry_delay(3), 480);
        assert_eq!(retry_delay(4), 1_920);
        assert_eq!(retry_delay(5), 7_680);
        assert_eq!(retry_delay(6), MAX_RETRY_SECS);
        assert_eq!(retry_delay(u32::MAX), MAX_RETRY_SECS);
    }

    #[test]
    fn a_refused_delivery_is_retried_with_the_same_event_id() {
        let secret = "whsec_outbox_test_secret";
        let (url, rx) = receiver(vec![500, 200]);
        let outbox = WebhookOutbox::open(&url, secret, None);
        let id = outbox.enqueue(&event());
        let now = now_unix();

        assert_eq!(outbox.deliver_due(now), 0);
        assert_eq!(outbox.pending_ids(), vec![id.clone()]);
        assert_eq!(outbox.next_due(), Some(now + FIRST_RETRY_SECS));
        assert_eq!(outbox.deliver_due(now + FIRST_RETRY_SECS - 1), 0);
        assert_eq!(outbox.deliver_due(now + FIRST_RETRY_SECS), 1);
        assert!(outbox.pending_ids().is_empty());

        let got = rx.join().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, got[1].1, "every delivery sends the same body");
        for (sig, body) in &got {
            let v =
                crate::hmac_webhook::verify_webhook(secret, body, sig, now_unix(), 300).unwrap();
            assert_eq!(v.event_id, id);
        }
        assert!(!got[0].1.contains('\n') && !got[0].1.contains('\t'));
    }

    #[test]
    fn an_unreachable_server_pauses_the_queue_and_a_restart_keeps_it() {
        let secret = "whsec_outbox_test_secret";
        let dir = temp_dir("restart");
        let path = dir.join("shop.webhooks");
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let down = format!("http://{}/hook", closed.local_addr().unwrap());
        drop(closed);

        let outbox = WebhookOutbox::open(&down, secret, Some(path.clone()));
        let a = outbox.enqueue(&event());
        let b = outbox.enqueue(&event());
        assert_ne!(a, b);
        let now = now_unix();
        assert_eq!(outbox.deliver_due(now), 0);
        assert_eq!(outbox.next_due(), Some(now + FIRST_RETRY_SECS));
        drop(outbox);

        let raw = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("ORDER-7"));

        let (url, rx) = receiver(vec![200, 200]);
        let reopened = WebhookOutbox::open(&url, secret, Some(path.clone()));
        assert_eq!(reopened.pending_ids(), vec![a.clone(), b.clone()]);
        assert_eq!(reopened.deliver_due(now + FIRST_RETRY_SECS), 2);
        let ids: Vec<String> = rx
            .join()
            .unwrap()
            .iter()
            .map(|(_, body)| {
                crate::hmac_webhook::webhook_event_id(body)
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(ids, vec![a, b]);
        assert!(
            WebhookOutbox::open(&url, secret, Some(path.clone()))
                .pending_ids()
                .is_empty()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_queue_sealed_with_another_secret_is_set_aside_not_overwritten() {
        let dir = temp_dir("aside");
        let path = dir.join("shop.webhooks");
        let old = WebhookOutbox::open(
            "http://127.0.0.1:1/x",
            "whsec_old_secret_value",
            Some(path.clone()),
        );
        old.enqueue(&event());
        drop(old);
        let new = WebhookOutbox::open(
            "http://127.0.0.1:1/x",
            "whsec_new_secret_value",
            Some(path.clone()),
        );
        assert!(new.pending_ids().is_empty());
        assert!(!path.exists());
        let aside = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".unreadable-"));
        assert!(aside);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn events_are_given_up_after_the_delivery_window() {
        let outbox = WebhookOutbox::open("http://127.0.0.1:1/x", "whsec_outbox_test_secret", None);
        outbox.enqueue(&event());
        let now = now_unix();
        assert_eq!(outbox.deliver_due(now + DELIVERY_WINDOW_SECS + 1), 0);
        assert!(outbox.pending_ids().is_empty());
    }

    #[test]
    fn the_worker_delivers_what_is_queued() {
        let secret = "whsec_outbox_test_secret";
        let (url, rx) = receiver(vec![204]);
        let outbox = WebhookOutbox::start(&url, secret, None).unwrap();
        let id = outbox.enqueue(&event());
        let got = rx.join().unwrap();
        assert_eq!(
            crate::hmac_webhook::webhook_event_id(&got[0].1),
            Some(id.as_str())
        );
        for _ in 0..100 {
            if outbox.pending_ids().is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("the delivered event stayed in the queue");
    }

    #[test]
    fn debug_redacts_webhook_secret() {
        let secret = "whsec_super_secret_do_not_log_12345";
        let outbox = WebhookOutbox::open("https://shop.example/hook", secret, None);
        let dbg = format!("{outbox:?}");
        assert!(!dbg.contains(secret), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn v2_seal_derives_salted_subkeys_rejects_zero_nonce_or_salt_and_opens_legacy_v1() {
        let secret = "whsec_outbox_v2_subkey_test_secret";
        let line = "evt_1\t100\t0\t100\t{\"id\":\"evt_1\"}\n";
        let a = seal(secret, line.as_bytes().to_vec());
        let b = seal(secret, line.as_bytes().to_vec());
        assert_eq!(&a[..8], &FILE_MAGIC_V2);
        assert_eq!(&b[..8], &FILE_MAGIC_V2);
        assert_ne!(&a[8..8 + SALT_LEN], &b[8..8 + SALT_LEN]);
        assert_ne!(a, b);
        let opened = open_sealed(secret, &a).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].id, "evt_1");

        // Tampering with the salt invalidates both the derived subkey and AAD.
        let mut bad_salt = a.clone();
        bad_salt[8] ^= 0x01;
        assert!(open_sealed(secret, &bad_salt).is_none());

        // All-zero salt or all-zero nonce in v2 must be rejected even with a matching tag.
        let mut zero_nonce = a.clone();
        zero_nonce[8 + SALT_LEN..8 + SALT_LEN + 12].fill(0);
        assert!(open_sealed(secret, &zero_nonce).is_none());
        let mut zero_salt = a.clone();
        zero_salt[8..8 + SALT_LEN].fill(0);
        assert!(open_sealed(secret, &zero_salt).is_none());

        // Legacy XCRWHQ01 blobs remain readable on upgrade, while zero-nonce v1 is rejected.
        let key = queue_key(secret);
        let nonce = [0x11u8; 12];
        let mut ct = line.as_bytes().to_vec();
        let tag = seal_in_place(&key, &nonce, &FILE_MAGIC_V1, &mut ct);
        let mut v1 = Vec::new();
        v1.extend_from_slice(&FILE_MAGIC_V1);
        v1.extend_from_slice(&nonce);
        v1.extend_from_slice(&ct);
        v1.extend_from_slice(&tag);
        let legacy = open_sealed(secret, &v1).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].id, "evt_1");

        let mut ct_zero = line.as_bytes().to_vec();
        let tag_zero = seal_in_place(&key, &[0u8; 12], &FILE_MAGIC_V1, &mut ct_zero);
        let mut v1_zero = Vec::new();
        v1_zero.extend_from_slice(&FILE_MAGIC_V1);
        v1_zero.extend_from_slice(&[0u8; 12]);
        v1_zero.extend_from_slice(&ct_zero);
        v1_zero.extend_from_slice(&tag_zero);
        assert!(open_sealed(secret, &v1_zero).is_none());
    }
}
