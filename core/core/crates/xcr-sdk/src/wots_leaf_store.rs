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

//! Crash-safe on-disk [`OneTimeLeafStore`] for hash-based WOTS+/Merkle guardian keys.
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
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_crypto::{OneTimeLeafStore, WOTS_MAX_SIGNATURES};
use xcr_primitives::Hash32;

const LEAF_FILE_MAGIC: &str = "XCR_WOTS_NEXT_LEAF_V1";
const LOCK_MAX_ATTEMPTS: u32 = 400;
const LOCK_BACKOFF_MS: u64 = 5;

/// Serializes all `FileLeafStore` mutations within this process so threads sharing a guardian key
/// never race on `wots-<hex>.lock` or treat their own process's active lock as stale.
static PROCESS_LEAF_LOCK: Mutex<()> = Mutex::new(());

fn now_unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn pid_is_dead(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    // Linux lists a live process as a directory under `/proc`. `xcr-secrets` and `xcr-sdk` do
    // not expose a process query for any other platform (`OpenProcess` is not among their
    // Windows calls, and `unsafe` is forbidden in this crate). A lock on those platforms is
    // therefore not treated as abandoned merely because time has passed.
    #[cfg(target_os = "linux")]
    {
        !Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// `Some` only when `lock_path` names a process that is gone.
///
/// The age of the file is never enough. A live process may hold the lock longer than any
/// timeout, and taking it would let two signers use the same one-time leaf. An empty or
/// unreadable lock has no process to check, so it is kept as well.
fn lock_appears_stale(lock_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(lock_path).ok()?;
    let pid = raw
        .trim()
        .split_whitespace()
        .next()
        .and_then(|p| p.parse::<u32>().ok())?;
    pid_is_dead(pid).then_some(raw)
}

struct KeyLockGuard {
    path: PathBuf,
}

impl Drop for KeyLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_key_lock(lock_path: &Path) -> io::Result<KeyLockGuard> {
    let mut prior_stale: Option<String> = None;
    for _ in 0..LOCK_MAX_ATTEMPTS {
        match xcr_secrets::owner_only::create_new_owner_only_file(lock_path) {
            Ok(mut f) => {
                let stamp = format!("{} {}\n", std::process::id(), now_unix_millis());
                let _ = f.write_all(stamp.as_bytes());
                let _ = f.flush();
                return Ok(KeyLockGuard {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if let Some(snapshot) = lock_appears_stale(lock_path) {
                    if prior_stale.as_deref() == Some(snapshot.as_str()) {
                        // The leaf counter is a different file. Removing the lock must not
                        // rewrite it, forwards or back.
                        let _ = fs::remove_file(lock_path);
                        prior_stale = None;
                        continue;
                    }
                    prior_stale = Some(snapshot);
                } else {
                    prior_stale = None;
                }
                thread::sleep(Duration::from_millis(LOCK_BACKOFF_MS));
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "timed out waiting for WOTS+ leaf lock {}",
            lock_path.display()
        ),
    ))
}

/// Durable per-key WOTS+ leaf counters stored as small files in one directory.
#[derive(Clone, Debug)]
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

    fn temp_counter_path(&self, key_root: &Hash32) -> PathBuf {
        self.dir.join(format!(
            "wots-{}.{}.leaf.tmp",
            key_root.to_hex(),
            std::process::id()
        ))
    }

    fn write_counter_locked(&self, key_root: &Hash32, next_leaf: u32) -> io::Result<()> {
        let path = self.counter_path(key_root);
        let tmp = self.temp_counter_path(key_root);
        let _ = fs::remove_file(&tmp);
        let mut file = xcr_secrets::owner_only::create_new_owner_only_file(&tmp)?;
        let res = (|| {
            writeln!(file, "{LEAF_FILE_MAGIC} {next_leaf}")?;
            file.sync_all()?;
            drop(file);
            xcr_durable_fs::rename_durably(&tmp, &path)
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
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
        let _file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("WOTS+ leaf counter {} already exists", path.display()),
            ));
        }
        self.write_counter_locked(key_root, 0)
    }

    /// Returns the next unused leaf for `key_root` without reserving it.
    pub fn next_unused_leaf(&self, key_root: &Hash32) -> io::Result<u32> {
        read_counter(&self.counter_path(key_root))
    }

    /// One-time signatures left for `key_root`.
    pub fn remaining_signatures(&self, key_root: &Hash32) -> io::Result<u32> {
        Ok(WOTS_MAX_SIGNATURES.saturating_sub(self.next_unused_leaf(key_root)?))
    }

    fn reserve(&self, key_root: &Hash32) -> io::Result<u32> {
        let _proc_guard = PROCESS_LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = acquire_key_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        let current = read_counter(&path)?;
        if current >= WOTS_MAX_SIGNATURES {
            return Ok(WOTS_MAX_SIGNATURES);
        }
        self.write_counter_locked(key_root, current + 1)?;
        Ok(current)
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

fn read_counter(path: &Path) -> io::Result<u32> {
    let text = fs::read_to_string(path)?;
    // A record a newer version wrote is refused, never reset: it may count leaves already used.
    xcr_secrets::key_file::WOTS_LEAF_COUNTER.refuse_newer(path, text.as_bytes())?;
    let malformed = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed WOTS+ leaf counter file {}", path.display()),
        )
    };
    let mut parts = text.split_whitespace();
    if parts.next() != Some(LEAF_FILE_MAGIC) {
        return Err(malformed());
    }
    let value: u32 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(malformed)?;
    if parts.next().is_some() || value > WOTS_MAX_SIGNATURES {
        return Err(malformed());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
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

        // Take the lock over only when its process is gone. A nonexistent Linux pid is
        // gone, so the workers must clear that lock. A timestamp alone is not enough, so a
        // pid this platform cannot prove dead is not planted.
        if pid_is_dead(999_999_999) {
            fs::write(store.lock_path(&root), "999999999 1\n").unwrap();
        }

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
        assert!(!store.lock_path(&root).exists());
        assert!(xcr_secrets::is_owner_only(&store.counter_path(&root)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lock_is_deleted_only_when_its_process_is_gone_and_the_counter_never_moves_backward() {
        let dir = scratch_dir("wots-lock-only-if-dead");
        let root = Hash32([0x11; 32]);
        let mut store = FileLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();
        assert_eq!(store.reserve_next_leaf(&root), Ok(0));
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);
        let counter = fs::read_to_string(store.counter_path(&root)).unwrap();

        let lock = store.lock_path(&root);
        // This process, recorded long ago: age does not make the lock ours to take.
        fs::write(&lock, format!("{} 1\n", std::process::id())).unwrap();
        assert!(lock_appears_stale(&lock).is_none());
        assert_eq!(
            fs::read_to_string(store.counter_path(&root)).unwrap(),
            counter
        );

        // No process id at all, however old the file looks.
        fs::write(&lock, "").unwrap();
        assert!(lock_appears_stale(&lock).is_none());
        fs::write(&lock, "not-a-pid 1\n").unwrap();
        assert!(lock_appears_stale(&lock).is_none());
        assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);

        // Some other pid, with a timestamp 30s would have called abandoned.
        fs::write(&lock, "999999999 1\n").unwrap();
        if pid_is_dead(999_999_999) {
            assert!(lock_appears_stale(&lock).is_some());
            assert_eq!(store.reserve_next_leaf(&root), Ok(1));
            assert_eq!(store.next_unused_leaf(&root).unwrap(), 2);
            assert!(!store.lock_path(&root).exists());
        } else {
            assert!(
                lock_appears_stale(&lock).is_none(),
                "a lock is not stale merely because it is old"
            );
            assert_eq!(
                fs::read_to_string(store.counter_path(&root)).unwrap(),
                counter
            );
            assert_eq!(store.next_unused_leaf(&root).unwrap(), 1);
            let _ = fs::remove_file(&lock);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
