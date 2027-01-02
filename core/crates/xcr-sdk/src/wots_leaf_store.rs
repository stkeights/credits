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

//! Crash-safe on-disk [`OneTimeLeafStore`] for hash-based WOTS+/Merkle guardian keys.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCR_WOTS_NEXT_LEAF_V1` counter formatting, parsing, and
//!   write-before-sign monotonic leaf reservation delegate to `xcr-protocol`
//!   (`xcr_crypto::wallet_derivation::WotsLeafGuard` via [`DurableWotsLeafSink`]), while local OS
//!   locking, owner-only file creation, and durable atomic rename remain here.
//!
//! A [`SignatureScheme::WotsPlusMerkle`](xcr_crypto::SignatureScheme::WotsPlusMerkle) key holds
//! [`WOTS_MAX_SIGNATURES`] one-time keys. Signing two different messages with the same one-time
//! key lets anyone forge signatures, so this store keeps a durable "next unused leaf" counter per
//! key and follows three rules:
//!
//! 1. **Reserve before signing.** The incremented counter is written to a temporary file,
//!    `fsync`ed, and atomically renamed over the old file *before* the leaf is handed out. A
//!    crash at any point can only waste a leaf, never reuse one.
//! 2. **Never guess.** A missing counter file is **not** treated as "start at 0", because that
//!    is exactly what happens after a wallet is restored from its seed on a new device, when
//!    earlier leaves may already have been used. New keys must be registered explicitly with
//!    [`FileLeafStore::register_new_key`]. Unreadable or malformed files are errors.
//! 3. **Never wrap.** When every leaf is used, the store keeps reporting
//!    [`WOTS_MAX_SIGNATURES`] and the keypair refuses to sign.
//!
//! File format, one file per key (`wots-<merkle_root_hex>.leaf`):
//! `XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_crypto::wallet_derivation::{
    DurableWotsLeafSink, WotsLeafError, WotsLeafGuard, format_wots_leaf_counter,
};
use xcr_crypto::{OneTimeLeafStore, WOTS_MAX_SIGNATURES};
use xcr_primitives::Hash32;

/// Serializes all `FileLeafStore` mutations within this process so threads sharing a guardian key
/// serialize cleanly before acquiring the OS kernel exclusive lock on `wots-<hex>.lock`.
static PROCESS_LEAF_LOCK: Mutex<()> = Mutex::new(());

struct KeyLockGuard {
    file: fs::File,
}

impl Drop for KeyLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        // Intentionally NEVER unlink the lockfile: removing a lockfile while another process holds
        // or opens the same path creates an inode split-brain race where two processes lock two
        // different inodes simultaneously. The OS kernel automatically releases the lock if this
        // process exits or crashes on Linux, macOS, and Windows alike.
    }
}

fn acquire_key_lock(lock_path: &Path) -> io::Result<KeyLockGuard> {
    let file = xcr_secrets::open_or_create_lock_file(lock_path)?;
    file.lock()?;
    Ok(KeyLockGuard { file })
}

/// Upper bound on a `wots-<hex>.leaf` counter file read from disk (`256` bytes).
const MAX_LEAF_COUNTER_FILE_BYTES: usize = 256;

/// Durable OS-locked file sink backing [`WotsLeafGuard::reserve_leaf`].
///
/// Holding a shared reference to [`KeyLockGuard`] ensures the encoded `XCR_WOTS_NEXT_LEAF_V1`
/// counter bytes are written atomically, `fsync`ed, and durably renamed only while the per-key OS
/// exclusive lock is held, with strict `key_root` binding and on-disk compare-and-swap against
/// monotonic rollback (`C-30a` / `16 C-03`).
struct LockedFileLeafSink<'a> {
    expected_key_root: Hash32,
    counter_path: &'a Path,
    _file_lock: &'a KeyLockGuard,
}

impl DurableWotsLeafSink for LockedFileLeafSink<'_> {
    type Error = io::Error;

    fn persist_next_leaf_bytes(&mut self, encoded_counter: &[u8]) -> Result<(), Self::Error> {
        xcr_secrets::owner_only::write_owner_only_file(self.counter_path, encoded_counter)
    }

    fn persist_monotonic_leaf_bytes(
        &mut self,
        key_root: Hash32,
        expected_prev_leaf: u32,
        next_leaf: u32,
        encoded_counter: &[u8],
    ) -> Result<(), Self::Error> {
        if key_root != self.expected_key_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WOTS+ leaf sink key_root mismatch (refusing cross-key reservation)",
            ));
        }
        if next_leaf != expected_prev_leaf.saturating_add(1) || next_leaf > WOTS_MAX_SIGNATURES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-monotonic WOTS+ leaf counter transition refused",
            ));
        }
        let on_disk = read_guard(self.counter_path, self.expected_key_root)?;
        if on_disk.next_leaf() != expected_prev_leaf {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "WOTS+ leaf counter CAS mismatch: expected {expected_prev_leaf} on disk, found {}",
                    on_disk.next_leaf()
                ),
            ));
        }
        xcr_secrets::owner_only::write_owner_only_file(self.counter_path, encoded_counter)
    }
}

/// Durable per-key WOTS+ leaf counters stored as small files in one directory.
///
/// Intentionally omits `Clone` and `Copy` (matching [`crate::FileForsLeafStore`]) so one-time
/// leaf store handles cannot be duplicated accidentally.
#[derive(Debug)]
pub struct FileLeafStore {
    dir: PathBuf,
}

impl FileLeafStore {
    /// Opens (creating if needed) a counter directory, e.g. `<wallet_dir>/guardian-leaves`.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        xcr_secrets::owner_only::create_owner_only_dir(&dir)?;
        Ok(Self { dir })
    }

    fn counter_path(&self, key_root: &Hash32) -> PathBuf {
        self.dir.join(format!("wots-{}.leaf", key_root.to_hex()))
    }

    fn lock_path(&self, key_root: &Hash32) -> PathBuf {
        self.dir.join(format!("wots-{}.lock", key_root.to_hex()))
    }

    /// Records a **brand-new, never-used** key so it can start signing at leaf 0.
    ///
    /// Only call this when the key was just created (e.g. right after generating a new wallet
    /// seed). A wallet restored from an existing seed may already have used earlier leaves on
    /// another device, so it must not register the same key again.
    /// Fails with [`io::ErrorKind::AlreadyExists`] if the key already has a counter, so an
    /// existing counter can never be reset.
    pub fn register_new_key(&self, key_root: &Hash32) -> io::Result<()> {
        let _proc_guard = PROCESS_LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        xcr_secrets::owner_only::create_owner_only_dir(&self.dir)?;
        let file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("WOTS+ leaf counter {} already exists", path.display()),
            ));
        }
        let guard = WotsLeafGuard::new_for_key(*key_root, 0);
        let encoded = format_wots_leaf_counter(guard.next_leaf()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "initial WOTS+ leaf counter exceeds maximum",
            )
        })?;
        let mut sink = LockedFileLeafSink {
            expected_key_root: *key_root,
            counter_path: &path,
            _file_lock: &file_lock,
        };
        sink.persist_next_leaf_bytes(encoded.as_bytes())
    }

    /// Returns the next unused leaf for `key_root` without reserving it.
    pub fn next_unused_leaf(&self, key_root: &Hash32) -> io::Result<u32> {
        Ok(read_guard(&self.counter_path(key_root), *key_root)?.next_leaf())
    }

    /// One-time signatures left for `key_root`.
    pub fn remaining_signatures(&self, key_root: &Hash32) -> io::Result<u32> {
        Ok(read_guard(&self.counter_path(key_root), *key_root)?.remaining())
    }

    /// Monotonically fast-forwards `key_root`'s durable counter to at least `min_next_leaf`
    /// (clamped to [`WOTS_MAX_SIGNATURES`]) without ever rewinding a higher on-disk counter
    /// (`C-30a` / `16 C-03`).
    ///
    /// Used after restoring a synced wallet folder or checking on-chain leaf usage so a stale
    /// backup copy can never reuse an already-spent WOTS+ one-time leaf.
    pub fn advance_at_least(&self, key_root: &Hash32, min_next_leaf: u32) -> io::Result<u32> {
        let _proc_guard = PROCESS_LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        let current = read_guard(&path, *key_root)?.next_leaf();
        let target = min_next_leaf.min(WOTS_MAX_SIGNATURES);
        if target <= current {
            return Ok(current);
        }
        let encoded = format_wots_leaf_counter(target).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "target WOTS+ leaf counter exceeds maximum",
            )
        })?;
        xcr_secrets::owner_only::write_owner_only_file(&path, encoded.as_bytes())?;
        Ok(target)
    }

    /// Reconciles `key_root`'s local durable leaf counter against the highest WOTS+ leaf index
    /// observed on chain (`highest_used_leaf`), advancing monotonically to
    /// `highest_used_leaf + 1` (capped at [`WOTS_MAX_SIGNATURES`]) and never rewinding.
    pub fn reconcile_on_chain_leaf(
        &self,
        key_root: &Hash32,
        highest_used_leaf: Option<u32>,
    ) -> io::Result<u32> {
        let min_next = match highest_used_leaf {
            Some(used) => used.saturating_add(1).min(WOTS_MAX_SIGNATURES),
            None => 0,
        };
        self.advance_at_least(key_root, min_next)
    }

    fn reserve(&self, key_root: &Hash32) -> io::Result<u32> {
        let _proc_guard = PROCESS_LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        let mut sink = LockedFileLeafSink {
            expected_key_root: *key_root,
            counter_path: &path,
            _file_lock: &file_lock,
        };
        reserve_locked(&path, *key_root, &mut sink)
    }

    #[cfg(test)]
    fn reserve_with_sink<S>(&self, key_root: &Hash32, sink: &mut S) -> io::Result<u32>
    where
        S: DurableWotsLeafSink<Error = io::Error>,
    {
        let _proc_guard = PROCESS_LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        reserve_locked(&self.counter_path(key_root), *key_root, sink)
    }
}

impl OneTimeLeafStore for FileLeafStore {
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String> {
        self.reserve(key_root).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                String::from(
                    "no usage record for this guardian key. If it has never signed, register it \
                     with FileLeafStore::register_new_key; if the wallet was restored from its \
                     seed, register a fresh guardian key instead of signing with this one",
                )
            } else {
                e.to_string()
            }
        })
    }
}

fn reserve_locked<S>(path: &Path, key_root: Hash32, sink: &mut S) -> io::Result<u32>
where
    S: DurableWotsLeafSink<Error = io::Error>,
{
    let mut guard = read_guard(path, key_root)?;
    match guard.reserve_leaf(sink) {
        Ok(reserved) => {
            debug_assert_eq!(reserved.key_root(), key_root);
            Ok(reserved.into_index())
        }
        Err(WotsLeafError::Exhausted) => Ok(WOTS_MAX_SIGNATURES),
        Err(WotsLeafError::PersistFailed(err)) => Err(err),
    }
}

fn read_guard(path: &Path, key_root: Hash32) -> io::Result<WotsLeafGuard> {
    let bytes =
        xcr_secrets::owner_only::read_owner_only_file_capped(path, MAX_LEAF_COUNTER_FILE_BYTES)?;
    // A record a newer version wrote is refused, never reset: it may count leaves already used.
    xcr_secrets::key_file::WOTS_LEAF_COUNTER.refuse_newer(path, &bytes)?;
    WotsLeafGuard::from_persisted_bytes_for_key(key_root, &bytes, WOTS_MAX_SIGNATURES).ok_or_else(
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed WOTS+ leaf counter file {}", path.display()),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::wallet_derivation::WOTS_LEAF_FILE_MAGIC as LEAF_FILE_MAGIC;
    use xcr_crypto::{Keypair, OneTimeSignError, SignatureScheme};

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-scratch")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn counters_survive_restarts_and_refuse_unknown_or_corrupt_keys() {
        let dir = scratch_dir("wots-leaf-store");
        let root = Hash32([0xab; 32]);

        let mut store = FileLeafStore::open(&dir).unwrap();
        // Unknown key: refuse rather than assume leaf 0.
        assert!(
            store
                .reserve_next_leaf(&root)
                .unwrap_err()
                .contains("register")
        );

        store.register_new_key(&root).unwrap();
        // Registering twice can never reset a counter.
        assert_eq!(
            store.register_new_key(&root).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(store.reserve_next_leaf(&root), Ok(0));
        assert_eq!(store.reserve_next_leaf(&root), Ok(1));

        // A fresh store over the same directory (an app restart) continues where it left off.
        let mut reopened = FileLeafStore::open(&dir).unwrap();
        assert_eq!(reopened.reserve_next_leaf(&root), Ok(2));
        assert_eq!(
            reopened.remaining_signatures(&root).unwrap(),
            WOTS_MAX_SIGNATURES - 3
        );

        // Used-up keys stay used up and are never rewritten back to 0.
        let path = reopened.counter_path(&root);
        fs::write(&path, format!("{LEAF_FILE_MAGIC} {WOTS_MAX_SIGNATURES}\n")).unwrap();
        assert_eq!(reopened.reserve_next_leaf(&root), Ok(WOTS_MAX_SIGNATURES));
        assert_eq!(reopened.reserve_next_leaf(&root), Ok(WOTS_MAX_SIGNATURES));

        // Corrupt files are errors, not "start again at 0".
        for bad in [
            "",
            "garbage",
            "XCR_WOTS_NEXT_LEAF_V1",
            "XCR_WOTS_NEXT_LEAF_V1 -1",
            "XCR_WOTS_NEXT_LEAF_V1 99999",
        ] {
            fs::write(&path, bad).unwrap();
            assert!(
                reopened.reserve_next_leaf(&root).is_err(),
                "accepted {bad:?}"
            );
        }

        // A record a newer version wrote is refused with an upgrade message and left as it is.
        fs::write(&path, "XCR_WOTS_NEXT_LEAF_V2 5 extra\n").unwrap();
        let err = reopened.next_unused_leaf(&root).unwrap_err();
        assert!(xcr_secrets::key_file::is_newer_format_error(&err), "{err}");
        assert!(
            reopened
                .reserve_next_leaf(&root)
                .unwrap_err()
                .contains("newer version")
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "XCR_WOTS_NEXT_LEAF_V2 5 extra\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guardian_key_continues_after_restart_instead_of_reusing_leaf_zero() {
        let dir = scratch_dir("wots-guardian-restart");
        let seed = [0x3c; 32];

        let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
        let pk = kp.public_key();
        let mut store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&pk.merkle_root).unwrap();
        let first = kp.sign_one_time(b"recover vault", &mut store).unwrap();

        // Simulate quitting the app: drop everything, rebuild the key from the seed.
        drop(kp);
        drop(store);
        let mut rebuilt = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
        let mut store = FileLeafStore::open(&dir).unwrap();
        let second = rebuilt
            .sign_one_time(b"recover vault again", &mut store)
            .unwrap();

        let leaf = |s: &xcr_crypto::Signature| match s {
            xcr_crypto::Signature::PqWots { leaf_index, .. } => *leaf_index,
            _ => unreachable!(),
        };
        assert_eq!((leaf(&first), leaf(&second)), (0, 1));
        assert!(pk.verify(b"recover vault", &first));
        assert!(pk.verify(b"recover vault again", &second));

        // A restored-from-seed wallet with no counter file refuses to sign at all.
        let other = scratch_dir("wots-guardian-restored");
        let mut restored_store = FileLeafStore::open(&other).unwrap();
        assert!(matches!(
            rebuilt.sign_one_time(b"x", &mut restored_store),
            Err(OneTimeSignError::StoreFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn concurrent_16_threads_x_8_reservations_yield_128_unique_leaves_and_recover_stale_locks() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Barrier};

        let dir = scratch_dir("wots-concurrent-16x8");
        let root = Hash32([0x5a; 32]);
        let store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();
        assert!(xcr_secrets::is_owner_only(&store.counter_path(&root)));

        // A leftover lockfile from a crashed process (on Linux, macOS, or Windows) has no live
        // OS kernel lock on it and must NEVER brick the guardian key.
        fs::write(store.lock_path(&root), "999999999 1\n").unwrap();

        let barrier = Arc::new(Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let dir_clone = dir.clone();
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut local_store = FileLeafStore::open(&dir_clone).unwrap();
                bar.wait();
                let mut reserved = Vec::with_capacity(8);
                for _ in 0..8 {
                    reserved.push(local_store.reserve_next_leaf(&root).unwrap());
                }
                reserved
            }));
        }

        let mut all_leaves = BTreeSet::new();
        for h in handles {
            for leaf in h.join().unwrap() {
                assert!(
                    all_leaves.insert(leaf),
                    "CRITICAL WOTS+ LEAF REUSE DETECTED: leaf {leaf} handed out twice!"
                );
            }
        }
        let expected: BTreeSet<u32> = (0..128).collect();
        assert_eq!(all_leaves, expected);
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 128);
        // The persistent lockfile is never unlinked on drop and is cleanly unlocked afterward.
        assert!(store.lock_path(&root).exists());
        let probe = xcr_secrets::open_or_create_lock_file(&store.lock_path(&root)).unwrap();
        probe.try_lock().expect("OS kernel lock released cleanly");
        probe.unlock().unwrap();
        assert!(xcr_secrets::is_owner_only(&store.counter_path(&root)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn os_kernel_lock_blocks_concurrent_holder_and_persists_without_bricking() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let dir = scratch_dir("wots-os-kernel-lock");
        let root = Hash32([0x11; 32]);
        let mut store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();
        assert_eq!(store.reserve_next_leaf(&root), Ok(0));
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);

        let lock_path = store.lock_path(&root);
        assert!(lock_path.exists());
        assert!(xcr_secrets::is_owner_only(&lock_path));

        // Hold an external OS exclusive lock on the persistent lockfile (simulating another
        // process actively reserving a WOTS+ leaf).
        let external = xcr_secrets::open_or_create_lock_file(&lock_path).unwrap();
        external.lock().unwrap();

        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let dir_bg = dir.clone();
        let worker = std::thread::spawn(move || {
            let mut s = FileLeafStore::open(&dir_bg).unwrap();
            let leaf = s.reserve_next_leaf(&root).unwrap();
            finished_bg.store(true, Ordering::SeqCst);
            leaf
        });

        std::thread::sleep(Duration::from_millis(60));
        assert!(
            !finished.load(Ordering::SeqCst),
            "worker must block while another holder owns the OS exclusive lock"
        );
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);

        // Release the external OS lock: worker wakes up immediately and reserves leaf 1.
        external.unlock().unwrap();
        drop(external);
        assert_eq!(worker.join().unwrap(), 1);
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 2);
        assert!(lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_failure_refuses_leaf_and_leaves_on_disk_counter_unchanged() {
        struct FailingSink {
            attempted: Vec<u8>,
        }

        impl DurableWotsLeafSink for FailingSink {
            type Error = io::Error;

            fn persist_next_leaf_bytes(
                &mut self,
                encoded_counter: &[u8],
            ) -> Result<(), Self::Error> {
                self.attempted = encoded_counter.to_vec();
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simulated fsync/rename failure",
                ))
            }
        }

        let dir = scratch_dir("wots-persist-failure");
        let root = Hash32([0xcd; 32]);
        let mut store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();
        assert_eq!(store.reserve_next_leaf(&root), Ok(0));

        let counter_path = store.counter_path(&root);
        let before_bytes = fs::read_to_string(&counter_path).unwrap();
        assert_eq!(before_bytes, format!("{LEAF_FILE_MAGIC} 1\n"));

        let mut failing_sink = FailingSink {
            attempted: Vec::new(),
        };
        let err = store
            .reserve_with_sink(&root, &mut failing_sink)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert!(err.to_string().contains("simulated fsync/rename failure"));
        assert_eq!(
            String::from_utf8(failing_sink.attempted).unwrap(),
            format!("{LEAF_FILE_MAGIC} 2\n")
        );

        // On-disk counter must remain completely unchanged at 1.
        assert_eq!(fs::read_to_string(&counter_path).unwrap(), before_bytes);
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);

        // Once persistence recovers, normal reservation cleanly allocates leaf 1 and persists 2.
        assert_eq!(store.reserve_next_leaf(&root), Ok(1));
        assert_eq!(
            fs::read_to_string(&counter_path).unwrap(),
            format!("{LEAF_FILE_MAGIC} 2\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_root_mismatch_cas_rollback_oversized_file_and_on_chain_reconciliation() {
        let dir = scratch_dir("wots-c30a-hardening");
        let root_a = Hash32([0x1A; 32]);
        let root_b = Hash32([0x2B; 32]);
        let mut store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&root_a).unwrap();
        assert_eq!(store.reserve_next_leaf(&root_a), Ok(0));

        // 1. Key-root mismatch and stale CAS rollback are refused by LockedFileLeafSink.
        {
            let lock = acquire_key_lock(&store.lock_path(&root_a)).unwrap();
            let path = store.counter_path(&root_a);
            let mut sink = LockedFileLeafSink {
                expected_key_root: root_a,
                counter_path: &path,
                _file_lock: &lock,
            };
            // Cross-key guard attempting to write to root_a's sink is refused.
            let mut wrong_guard = WotsLeafGuard::new_for_key(root_b, 1);
            let err = wrong_guard.reserve_leaf(&mut sink).unwrap_err();
            assert!(
                matches!(err, WotsLeafError::PersistFailed(e) if e.kind() == io::ErrorKind::InvalidInput)
            );

            // Stale expected_prev_leaf (0 instead of on-disk 1) is refused by CAS check.
            let err = sink
                .persist_monotonic_leaf_bytes(root_a, 0, 1, b"XCR_WOTS_NEXT_LEAF_V1 1\n")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(store.next_unused_leaf(&root_a).unwrap(), 1);

        // 2. Machine/backup-clone reconciliation fast-forwards monotonically and NEVER rewinds.
        assert_eq!(
            store.reconcile_on_chain_leaf(&root_a, Some(41)).unwrap(),
            42
        );
        assert_eq!(store.next_unused_leaf(&root_a).unwrap(), 42);
        assert_eq!(store.reserve_next_leaf(&root_a), Ok(42));
        assert_eq!(store.next_unused_leaf(&root_a).unwrap(), 43);
        // Attempting to reconcile with an older leaf or advance_at_least below 43 NEVER rewinds.
        assert_eq!(store.reconcile_on_chain_leaf(&root_a, Some(5)).unwrap(), 43);
        assert_eq!(store.advance_at_least(&root_a, 0).unwrap(), 43);
        assert_eq!(store.next_unused_leaf(&root_a).unwrap(), 43);

        // 3. Oversized counter file (> 256 B) is refused by capped owner-only reader.
        let path = store.counter_path(&root_a);
        let bloat = vec![b' '; MAX_LEAF_COUNTER_FILE_BYTES + 64];
        xcr_secrets::owner_only::write_owner_only_file(&path, &bloat).unwrap();
        assert!(store.next_unused_leaf(&root_a).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
