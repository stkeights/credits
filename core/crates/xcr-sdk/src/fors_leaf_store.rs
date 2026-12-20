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

//! Crash-safe on-disk durable usage store for hash-based **FORS** few-time escape keys (`ID-06`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCR_FORS_USED_SIGS_V1` counter formatting, parsing, and
//!   write-before-sign reservation delegate directly to `xcr-protocol`
//!   (`xcr_crypto::fors::ForsLeafGuard` via [`DurableForsSink`]), while local OS locking,
//!   owner-only file creation, and durable atomic rename remain here.
//!
//! A [`ForsFewTimeKeypair`] is a few-time hash-based escape key (`MAX_FORS_SAFE_PQ_SIGNATURES = 1`
//! for full 128-bit PQ security; hard SDK lifetime ceiling [`MAX_FORS_USES`] = `4` total uses,
//! reconciling `1` mandatory `XCRPOP01` registration proof-of-possession signature plus up to `3`
//! post-PoP escape rotations/replacements). Persisting its signature counter on disk **before**
//! signing guarantees that process restarts can never reset the counter and accidentally weaken
//! or forge a FORS escape root.
//!
//! File format, one file per FORS public root (`fors-<root_hex>.leaf`):
//! `XCR_FORS_USED_SIGS_V1 <used_signatures>\n`

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_crypto::fors::{
    DurableForsSink, ForsFewTimeKeypair, ForsFewTimeSignature, ForsGuardError, ForsLeafGuard,
    MAX_FORS_ESCAPE_SIGNATURES, MAX_FORS_SAFE_PQ_SIGNATURES, ReservedForsSignature,
    format_fors_usage_counter,
};
use xcr_primitives::Hash32;

/// Hard lifetime cap on total FORS signatures permitted per escape key across PoP registration,
/// escape rotations, and escape replacements (`4`, aligned with `MAX_MULTISIG_FORS_ESCAPE_USES`).
///
/// At `r <= 4` signatures under `FORS-32x8`, classical forgery probability stays `<= (4/256)^32 =
/// 2^-192` and Grover quantum security stays `~96` bits (`128` bits at `r = 1`).
pub const MAX_FORS_USES: u32 = xcr_contracts::key_rotation::MAX_MULTISIG_FORS_ESCAPE_USES as u32;

/// Number of FORS signatures consumed by the mandatory `XCRPOP01` registration proof-of-possession.
pub const FORS_POP_USES: u32 = 1;

/// Maximum post-PoP escape rotations or replacements allowed per FORS escape key (`3`), ensuring
/// `FORS_POP_USES + MAX_FORS_POST_POP_USES == MAX_FORS_USES` (`1 + 3 = 4`).
pub const MAX_FORS_POST_POP_USES: u32 = MAX_FORS_USES - FORS_POP_USES;

/// Upper bound on a `fors-<hex>.leaf` counter file read from disk (`256` bytes).
const MAX_FORS_COUNTER_FILE_BYTES: usize = 256;

/// Serializes in-process `FileForsLeafStore` mutations before acquiring the OS exclusive lock on
/// `fors-<hex>.lock`.
static PROCESS_FORS_LOCK: Mutex<()> = Mutex::new(());

struct ForsLockGuard {
    file: fs::File,
}

impl Drop for ForsLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        // Persistent lockfile: intentionally never unlinked so concurrent processes share one inode.
    }
}

fn acquire_fors_lock(lock_path: &Path) -> io::Result<ForsLockGuard> {
    let file = xcr_secrets::open_or_create_lock_file(lock_path)?;
    file.lock()?;
    Ok(ForsLockGuard { file })
}

struct LockedFileForsSink<'a> {
    expected_key_root: Hash32,
    counter_path: &'a Path,
    max_signatures: u32,
    _file_lock: &'a ForsLockGuard,
}

impl DurableForsSink for LockedFileForsSink<'_> {
    type Error = io::Error;

    fn persist_used_signatures_bytes(
        &mut self,
        key_root: Hash32,
        expected_prev_used: u32,
        next_used: u32,
        encoded_counter: &[u8],
    ) -> Result<(), Self::Error> {
        if key_root != self.expected_key_root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FORS leaf sink key_root mismatch (refusing cross-key reservation)",
            ));
        }
        if next_used != expected_prev_used.saturating_add(1)
            || next_used > self.max_signatures.min(MAX_FORS_USES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-monotonic FORS usage counter transition refused",
            ));
        }
        let on_disk = read_guard(
            self.counter_path,
            self.expected_key_root,
            MAX_FORS_ESCAPE_SIGNATURES,
        )?;
        if on_disk.used_signatures() != expected_prev_used {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "FORS usage counter CAS mismatch: expected {expected_prev_used} on disk, found {}",
                    on_disk.used_signatures()
                ),
            ));
        }
        xcr_secrets::owner_only::write_owner_only_file(self.counter_path, encoded_counter)
    }
}

/// Durable per-key FORS escape-key signature counters stored as owner-only files in one directory.
///
/// Intentionally omits `Clone` and `Copy` so callers hold exclusive `&mut FileForsLeafStore`
/// ownership when mutating or signing with one-time/few-time FORS escape keys.
#[derive(Debug)]
pub struct FileForsLeafStore {
    dir: PathBuf,
}

impl FileForsLeafStore {
    /// Opens (creating owner-only if needed) a FORS counter directory, e.g. `<wallet_dir>/fors-leaves`.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        xcr_secrets::owner_only::create_owner_only_dir(&dir)?;
        Ok(Self { dir })
    }

    fn counter_path(&self, key_root: &Hash32) -> PathBuf {
        self.dir.join(format!("fors-{}.leaf", key_root.to_hex()))
    }

    fn lock_path(&self, key_root: &Hash32) -> PathBuf {
        self.dir.join(format!("fors-{}.lock", key_root.to_hex()))
    }

    /// Registers a **brand-new, never-used** FORS escape key so it starts at `0` used signatures.
    ///
    /// Fails with [`io::ErrorKind::AlreadyExists`] if a counter already exists, preventing resets.
    /// Never call this on a restored wallet whose escape key was already registered on-chain —
    /// use [`Self::recover_existing_key`] with an authenticated on-chain usage floor (`>= 1`)
    /// instead.
    pub fn register_new_key(&mut self, key_root: &Hash32) -> io::Result<()> {
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        xcr_secrets::owner_only::create_owner_only_dir(&self.dir)?;
        let _file_lock = acquire_fors_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("FORS usage counter {} already exists", path.display()),
            ));
        }
        let guard = ForsLeafGuard::new_for_key(*key_root, 0);
        let encoded = format_fors_usage_counter(guard.used_signatures()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "initial FORS usage counter invalid",
            )
        })?;
        xcr_secrets::owner_only::write_owner_only_file(&path, encoded.as_bytes())
    }

    /// Explicit authenticated recovery for an **already-registered** FORS escape key restored on a
    /// new machine where no local counter file exists yet.
    ///
    /// - Refuses `min_observed_uses == 0` (a restored escape key can NEVER silently reset to `0`;
    ///   any registered escape key has already consumed at least its `XCRPOP01` PoP signature).
    /// - Refuses `min_observed_uses > MAX_FORS_USES`.
    /// - If a local counter file already exists, monotonically advances to
    ///   `current.max(min_observed_uses)` and never rewinds.
    pub fn recover_existing_key(
        &mut self,
        key_root: &Hash32,
        min_observed_uses: u32,
    ) -> io::Result<u32> {
        if min_observed_uses == 0 || min_observed_uses > MAX_FORS_USES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "authenticated FORS counter recovery requires min_observed_uses in 1..={MAX_FORS_USES}, got {min_observed_uses}"
                ),
            ));
        }
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        xcr_secrets::owner_only::create_owner_only_dir(&self.dir)?;
        let _file_lock = acquire_fors_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        let target = match read_guard(&path, *key_root, MAX_FORS_ESCAPE_SIGNATURES) {
            Ok(existing) => {
                let current = existing.used_signatures();
                if min_observed_uses <= current {
                    return Ok(current);
                }
                min_observed_uses
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => min_observed_uses,
            Err(e) => return Err(e),
        };
        let encoded = format_fors_usage_counter(target).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovered FORS usage counter exceeds maximum",
            )
        })?;
        xcr_secrets::owner_only::write_owner_only_file(&path, encoded.as_bytes())?;
        Ok(target)
    }

    /// Returns how many FORS signatures have been durably recorded for `key_root`, acquiring the
    /// per-key process and OS file lock before reading. Fails closed with `NotFound` when missing
    /// (never defaults a missing counter to `0`).
    pub fn used_signatures(&self, key_root: &Hash32) -> io::Result<u32> {
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = acquire_fors_lock(&self.lock_path(key_root))?;
        Ok(read_guard(
            &self.counter_path(key_root),
            *key_root,
            MAX_FORS_ESCAPE_SIGNATURES,
        )?
        .used_signatures())
    }

    /// Returns how many FORS signatures remain for `key_root` under `max_signatures`
    /// (clamped to [`MAX_FORS_USES`] = `4`).
    pub fn remaining_signatures(&self, key_root: &Hash32, max_signatures: u32) -> io::Result<u32> {
        let used = self.used_signatures(key_root)?;
        let cap = max_signatures.min(MAX_FORS_USES);
        Ok(cap.saturating_sub(used))
    }

    /// Monotonically fast-forwards `key_root`'s durable FORS counter to at least `min_used`
    /// (clamped to [`MAX_FORS_USES`]) without ever rewinding a higher counter. Fails closed if the
    /// counter file does not exist.
    pub fn advance_at_least(&mut self, key_root: &Hash32, min_used: u32) -> io::Result<u32> {
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = acquire_fors_lock(&self.lock_path(key_root))?;
        let path = self.counter_path(key_root);
        let current = read_guard(&path, *key_root, MAX_FORS_ESCAPE_SIGNATURES)?.used_signatures();
        let target = min_used.min(MAX_FORS_USES);
        if target <= current {
            return Ok(current);
        }
        let encoded = format_fors_usage_counter(target).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "target FORS usage counter exceeds maximum",
            )
        })?;
        xcr_secrets::owner_only::write_owner_only_file(&path, encoded.as_bytes())?;
        Ok(target)
    }

    /// Durably reserves one FORS signature slot under `max_signatures` (clamped to
    /// [`MAX_FORS_USES`] = `4`) before signing (`ID-06`).
    pub fn reserve_signature(
        &mut self,
        key_root: &Hash32,
        max_signatures: u32,
    ) -> Result<ReservedForsSignature, ForsGuardError<io::Error>> {
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file_lock =
            acquire_fors_lock(&self.lock_path(key_root)).map_err(ForsGuardError::PersistFailed)?;
        let path = self.counter_path(key_root);
        let cap = max_signatures.min(MAX_FORS_USES);
        let mut guard = read_guard_for_reserve(&path, *key_root, cap)?;
        let mut sink = LockedFileForsSink {
            expected_key_root: *key_root,
            counter_path: &path,
            max_signatures: cap,
            _file_lock: &file_lock,
        };
        guard.reserve_signature(&mut sink)
    }

    /// Durably reserves slot `0` and signs the mandatory `XCRPOP01` registration
    /// proof-of-possession over `pop_message`.
    ///
    /// Only permitted on a brand-new registered FORS key with `used_signatures == 0`, durably
    /// fsyncing counter `1` BEFORE returning the PoP signature. Refuses missing counters or keys
    /// that have already consumed `>= 1` signature.
    pub fn sign_escape_pop(
        &mut self,
        escape: &mut ForsFewTimeKeypair,
        pop_message: &[u8],
    ) -> Result<ForsFewTimeSignature, ForsGuardError<io::Error>> {
        self.sign_escape_with_max(escape, pop_message, FORS_POP_USES)
    }

    /// Durably reserves a slot and signs `message` with `escape`, enforcing the strict
    /// 128-bit PQ budget ([`MAX_FORS_SAFE_PQ_SIGNATURES`] = `1`) by default (`ID-06`).
    pub fn sign_escape(
        &mut self,
        escape: &mut ForsFewTimeKeypair,
        message: &[u8],
    ) -> Result<ForsFewTimeSignature, ForsGuardError<io::Error>> {
        self.sign_escape_with_max(escape, message, MAX_FORS_SAFE_PQ_SIGNATURES)
    }

    /// Durably reserves a slot and signs `message` with `escape` up to `max_signatures`
    /// (clamped to [`MAX_FORS_USES`] = `4`).
    pub fn sign_escape_with_max(
        &mut self,
        escape: &mut ForsFewTimeKeypair,
        message: &[u8],
        max_signatures: u32,
    ) -> Result<ForsFewTimeSignature, ForsGuardError<io::Error>> {
        let key_root = escape.public_key().root;
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file_lock =
            acquire_fors_lock(&self.lock_path(&key_root)).map_err(ForsGuardError::PersistFailed)?;
        let path = self.counter_path(&key_root);
        let cap = max_signatures.min(MAX_FORS_USES);
        let mut guard = read_guard_for_reserve(&path, key_root, cap)?;
        let mut sink = LockedFileForsSink {
            expected_key_root: key_root,
            counter_path: &path,
            max_signatures: cap,
            _file_lock: &file_lock,
        };
        escape.sign_durable(message, &mut guard, &mut sink)
    }

    /// Atomically acquires the per-key process and OS file lock BEFORE reading the counter,
    /// reconciling the PoP-vs-rotation budget (`<= MAX_FORS_USES`), deriving the exact locked
    /// on-chain `escape_sig_slot`, invoking `build_message(slot)`, durably fsyncing `used + 1`
    /// BEFORE emitting the signature, and returning `(slot, signature)`.
    ///
    /// Eliminates unlocked slot-read TOCTOU races where two concurrent callers could read the
    /// same `used_signatures` value and sign conflicting digests for the same on-chain slot:
    /// - When `pop_already_consumed` is `true` (all post-`XCRPOP01` registered keys), fails closed
    ///   if the on-disk counter is `0` (refusing an unauthenticated counter reset) and maps total
    ///   uses `1, 2, 3` -> on-chain slots `0, 1, 2` (total `1 PoP + 3 actions = 4 = MAX_FORS_USES`).
    /// - When `pop_already_consumed` is `false` (e.g. legacy/multisig member keys without PoP),
    ///   maps total uses `0, 1, 2, 3` -> slots `0, 1, 2, 3` (capped at `MAX_FORS_USES = 4`).
    pub fn sign_escape_slot_locked<F>(
        &mut self,
        escape: &mut ForsFewTimeKeypair,
        pop_already_consumed: bool,
        max_signatures: u32,
        build_message: F,
    ) -> Result<(u8, ForsFewTimeSignature), ForsGuardError<io::Error>>
    where
        F: FnOnce(u8) -> io::Result<Vec<u8>>,
    {
        let key_root = escape.public_key().root;
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file_lock =
            acquire_fors_lock(&self.lock_path(&key_root)).map_err(ForsGuardError::PersistFailed)?;
        let path = self.counter_path(&key_root);
        let cap = max_signatures.min(MAX_FORS_USES);
        let mut guard = read_guard_for_reserve(&path, key_root, cap)?;
        let used = guard.used_signatures();
        let on_chain_slot = if pop_already_consumed {
            used.checked_sub(FORS_POP_USES).ok_or_else(|| {
                ForsGuardError::PersistFailed(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FORS usage counter is 0 for a key expected to have already signed PoP; refusing unauthenticated reset",
                ))
            })?
        } else {
            used
        };
        let slot_u8 =
            u8::try_from(on_chain_slot).map_err(|_| ForsGuardError::Exhausted { max: cap })?;
        let message = build_message(slot_u8).map_err(ForsGuardError::PersistFailed)?;
        let mut sink = LockedFileForsSink {
            expected_key_root: key_root,
            counter_path: &path,
            max_signatures: cap,
            _file_lock: &file_lock,
        };
        let sig = escape.sign_durable(&message, &mut guard, &mut sink)?;
        Ok((slot_u8, sig))
    }

    #[cfg(test)]
    fn sign_with_sink<S>(
        &mut self,
        escape: &mut ForsFewTimeKeypair,
        message: &[u8],
        max_signatures: u32,
        sink: &mut S,
    ) -> Result<ForsFewTimeSignature, ForsGuardError<S::Error>>
    where
        S: DurableForsSink<Error = io::Error>,
    {
        let key_root = escape.public_key().root;
        let _proc_guard = PROCESS_FORS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock =
            acquire_fors_lock(&self.lock_path(&key_root)).map_err(ForsGuardError::PersistFailed)?;
        let path = self.counter_path(&key_root);
        let cap = max_signatures.min(MAX_FORS_USES);
        let mut guard = read_guard_for_reserve(&path, key_root, cap)?;
        escape.sign_durable(message, &mut guard, sink)
    }
}

fn read_guard(path: &Path, key_root: Hash32, max_signatures: u32) -> io::Result<ForsLeafGuard> {
    let bytes =
        xcr_secrets::owner_only::read_owner_only_file_capped(path, MAX_FORS_COUNTER_FILE_BYTES)?;
    ForsLeafGuard::from_persisted_bytes(key_root, &bytes, max_signatures).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed FORS usage counter file {}", path.display()),
        )
    })
}

fn read_guard_for_reserve(
    path: &Path,
    key_root: Hash32,
    cap: u32,
) -> Result<ForsLeafGuard, ForsGuardError<io::Error>> {
    let raw_guard = read_guard(path, key_root, MAX_FORS_ESCAPE_SIGNATURES)
        .map_err(ForsGuardError::PersistFailed)?;
    let used = raw_guard.used_signatures();
    if used >= cap {
        return Err(ForsGuardError::Exhausted { max: cap });
    }
    Ok(ForsLeafGuard::new_for_key_with_max(key_root, used, cap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::fors::FORS_USAGE_FILE_MAGIC;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-scratch")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn fors_counter_persists_across_restarts_enforces_pq_safe_and_max_fors_uses_budget() {
        let dir = scratch_dir("fors-leaf-store-restart");
        let seed = [0x4Eu8; 32];
        let mut kp = ForsFewTimeKeypair::from_seed_shake256(seed);
        let root = kp.public_key().root;
        let mut store = FileForsLeafStore::open(&dir).unwrap();

        // Unknown key cannot sign or read counter before explicit registration/recovery.
        assert!(matches!(
            store.sign_escape(&mut kp, b"escape-1"),
            Err(ForsGuardError::PersistFailed(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(
            store.used_signatures(&root).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        store.register_new_key(&root).unwrap();
        assert_eq!(
            store.register_new_key(&root).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(store.used_signatures(&root).unwrap(), 0);
        assert_eq!(
            store
                .remaining_signatures(&root, MAX_FORS_SAFE_PQ_SIGNATURES)
                .unwrap(),
            1
        );

        // First durable PQ-safe escape signature succeeds and persists counter = 1.
        let sig1 = store.sign_escape(&mut kp, b"escape-rotation-1").unwrap();
        assert!(kp.public_key().verify_shake256(b"escape-rotation-1", &sig1));
        assert_eq!(store.used_signatures(&root).unwrap(), 1);

        // Simulate process restart: rebuild keypair from seed & reopen store!
        drop(kp);
        drop(store);
        let mut rebuilt = ForsFewTimeKeypair::from_seed_shake256(seed);
        let mut reopened = FileForsLeafStore::open(&dir).unwrap();
        assert_eq!(reopened.used_signatures(&root).unwrap(), 1);

        // Strict PQ-safe cap (`MAX_FORS_SAFE_PQ_SIGNATURES = 1`) now refuses further signing!
        assert!(matches!(
            reopened.sign_escape(&mut rebuilt, b"escape-rotation-2"),
            Err(ForsGuardError::Exhausted { max: 1 })
        ));

        // Even requesting `MAX_FORS_ESCAPE_SIGNATURES` (8) or `u32::MAX` clamps strictly to
        // `MAX_FORS_USES` (4), continuing from slot 1 -> 4 and refusing the 5th use fail-closed!
        for i in 1..MAX_FORS_USES {
            let msg = format!("escape-extra-{i}");
            let sig = reopened
                .sign_escape_with_max(&mut rebuilt, msg.as_bytes(), MAX_FORS_ESCAPE_SIGNATURES)
                .unwrap();
            assert!(rebuilt.public_key().verify_shake256(msg.as_bytes(), &sig));
            assert_eq!(reopened.used_signatures(&root).unwrap(), i + 1);
        }
        assert!(matches!(
            reopened.sign_escape_with_max(&mut rebuilt, b"overflow", u32::MAX),
            Err(ForsGuardError::Exhausted { max: MAX_FORS_USES })
        ));

        // Monotonic advance_at_least never rewinds.
        assert_eq!(reopened.advance_at_least(&root, 0).unwrap(), MAX_FORS_USES);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fors_persistence_failure_and_key_mismatch_never_emit_signature_or_advance_counter() {
        struct FailingForsSink {
            attempted: Vec<u8>,
        }
        impl DurableForsSink for FailingForsSink {
            type Error = io::Error;
            fn persist_used_signatures_bytes(
                &mut self,
                _key_root: Hash32,
                _expected_prev_used: u32,
                _next_used: u32,
                encoded_counter: &[u8],
            ) -> Result<(), Self::Error> {
                self.attempted = encoded_counter.to_vec();
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simulated FORS fsync failure",
                ))
            }
        }

        let dir = scratch_dir("fors-persist-fail");
        let mut kp = ForsFewTimeKeypair::from_seed_shake256([0x71; 32]);
        let other = ForsFewTimeKeypair::from_seed_shake256([0x72; 32]);
        let root = kp.public_key().root;
        let mut store = FileForsLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();

        let mut sink = FailingForsSink {
            attempted: Vec::new(),
        };
        let err = store
            .sign_with_sink(&mut kp, b"msg", MAX_FORS_USES, &mut sink)
            .unwrap_err();
        assert!(
            matches!(err, ForsGuardError::PersistFailed(e) if e.kind() == io::ErrorKind::WriteZero)
        );
        assert_eq!(
            String::from_utf8(sink.attempted).unwrap(),
            format!("{FORS_USAGE_FILE_MAGIC} 1\n")
        );
        assert_eq!(store.used_signatures(&root).unwrap(), 0);

        // Cross-key reserved slot refused by keypair!
        let reserved = store.reserve_signature(&root, MAX_FORS_USES).unwrap();
        let mut other_mut = other;
        assert_eq!(
            other_mut.sign_with_reserved_slot(b"cross-key", reserved),
            Err(xcr_crypto::fors::ForsError::KeyRootMismatch)
        );
        // Oversized counter file refused by capped reader.
        let path = store.counter_path(&root);
        xcr_secrets::owner_only::write_owner_only_file(
            &path,
            &vec![b' '; MAX_FORS_COUNTER_FILE_BYTES + 32],
        )
        .unwrap();
        assert!(store.used_signatures(&root).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fors_write_before_sign_persists_before_signature_and_reconciles_pop_vs_rotation_budget() {
        struct WriteBeforeSignVerifierSink {
            counter_path: PathBuf,
            saw_persisted_before_return: bool,
        }
        impl DurableForsSink for WriteBeforeSignVerifierSink {
            type Error = io::Error;
            fn persist_used_signatures_bytes(
                &mut self,
                _key_root: Hash32,
                expected_prev_used: u32,
                next_used: u32,
                encoded_counter: &[u8],
            ) -> Result<(), Self::Error> {
                assert_eq!(next_used, expected_prev_used + 1);
                xcr_secrets::owner_only::write_owner_only_file(
                    &self.counter_path,
                    encoded_counter,
                )?;
                let persisted = xcr_secrets::owner_only::read_owner_only_file_capped(
                    &self.counter_path,
                    MAX_FORS_COUNTER_FILE_BYTES,
                )?;
                assert_eq!(persisted, encoded_counter);
                self.saw_persisted_before_return = true;
                Ok(())
            }
        }

        let dir = scratch_dir("fors-wbs-pop-reconcile");
        let seed = [0x91u8; 32];
        let mut kp = ForsFewTimeKeypair::from_seed_shake256(seed);
        let root = kp.public_key().root;
        let mut store = FileForsLeafStore::open(&dir).unwrap();
        store.register_new_key(&root).unwrap();

        // 1. Prove write-before-sign writes counter = 1 to disk BEFORE sign_with_sink returns.
        let mut spy_sink = WriteBeforeSignVerifierSink {
            counter_path: store.counter_path(&root),
            saw_persisted_before_return: false,
        };
        let sig_wbs = store
            .sign_with_sink(&mut kp, b"wbs-check", MAX_FORS_USES, &mut spy_sink)
            .unwrap();
        assert!(spy_sink.saw_persisted_before_return);
        assert!(kp.public_key().verify_shake256(b"wbs-check", &sig_wbs));
        assert_eq!(store.used_signatures(&root).unwrap(), 1);

        // 2. Full PoP + rotation budget reconciliation on a fresh key:
        //    1 PoP (`sign_escape_pop` -> total 1) + 3 post-PoP locked slots (`0, 1, 2` -> total 4)
        //    and the 5th total use fails closed with Exhausted { max: 4 }!
        let mut kp2 = ForsFewTimeKeypair::from_seed_shake256([0x92u8; 32]);
        let root2 = kp2.public_key().root;
        store.register_new_key(&root2).unwrap();

        // Refuses post-PoP slot signing while counter is still 0 (blocks silent counter reset!).
        assert!(matches!(
            store.sign_escape_slot_locked(&mut kp2, true, MAX_FORS_USES, |slot| Ok(vec![slot])),
            Err(ForsGuardError::PersistFailed(e)) if e.kind() == io::ErrorKind::InvalidData
        ));

        let pop_sig = store.sign_escape_pop(&mut kp2, b"xcr-pop-0").unwrap();
        assert!(kp2.public_key().verify_shake256(b"xcr-pop-0", &pop_sig));
        assert_eq!(store.used_signatures(&root2).unwrap(), 1);
        // PoP can never be signed twice.
        assert!(matches!(
            store.sign_escape_pop(&mut kp2, b"xcr-pop-replay"),
            Err(ForsGuardError::Exhausted { max: FORS_POP_USES })
        ));

        for expected_slot in 0..MAX_FORS_POST_POP_USES as u8 {
            let (slot, sig) = store
                .sign_escape_slot_locked(&mut kp2, true, MAX_FORS_USES, |s| {
                    Ok(format!("replace-slot-{s}").into_bytes())
                })
                .unwrap();
            assert_eq!(slot, expected_slot);
            assert!(
                kp2.public_key()
                    .verify_shake256(format!("replace-slot-{slot}").as_bytes(), &sig)
            );
            assert_eq!(
                store.used_signatures(&root2).unwrap(),
                FORS_POP_USES + u32::from(expected_slot) + 1
            );
        }
        // Total uses == MAX_FORS_USES (4): any further use fails closed!
        assert_eq!(store.used_signatures(&root2).unwrap(), MAX_FORS_USES);
        assert!(matches!(
            store.sign_escape_slot_locked(&mut kp2, true, MAX_FORS_USES, |s| Ok(vec![s])),
            Err(ForsGuardError::Exhausted { max: MAX_FORS_USES })
        ));

        // 3. Restored key recovery refuses silent reset to 0 and never rewinds existing counters.
        let missing_root = Hash32([0xFE; 32]);
        assert_eq!(
            store
                .recover_existing_key(&missing_root, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            store
                .recover_existing_key(&missing_root, MAX_FORS_USES + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(store.recover_existing_key(&missing_root, 1).unwrap(), 1);
        assert_eq!(store.used_signatures(&missing_root).unwrap(), 1);
        assert_eq!(store.recover_existing_key(&missing_root, 3).unwrap(), 3);
        assert_eq!(store.recover_existing_key(&missing_root, 1).unwrap(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_fors_toctou_race_across_12_threads_never_reuses_slots_and_fails_closed_at_max() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Barrier};

        let dir = scratch_dir("fors-toctou-race-12");
        let seed = [0xA7u8; 32];
        let kp = ForsFewTimeKeypair::from_seed_shake256(seed);
        let root = kp.public_key().root;
        {
            let mut init_store = FileForsLeafStore::open(&dir).unwrap();
            init_store.register_new_key(&root).unwrap();
        }

        let barrier = Arc::new(Barrier::new(12));
        let mut handles = Vec::with_capacity(12);
        for tid in 0..12u8 {
            let dir_clone = dir.clone();
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut local_kp = ForsFewTimeKeypair::from_seed_shake256(seed);
                let mut local_store = FileForsLeafStore::open(&dir_clone).unwrap();
                bar.wait();
                local_store.sign_escape_slot_locked(&mut local_kp, false, u32::MAX, |slot| {
                    Ok(format!("race-tid-{tid}-slot-{slot}").into_bytes())
                })
            }));
        }

        let mut granted_slots = BTreeSet::new();
        let mut exhausted_count = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok((slot, _sig)) => {
                    assert!(
                        granted_slots.insert(slot),
                        "CRITICAL FORS TOCTOU REUSE: slot {slot} granted twice!"
                    );
                }
                Err(ForsGuardError::Exhausted { max }) => {
                    assert_eq!(max, MAX_FORS_USES);
                    exhausted_count += 1;
                }
                Err(other) => panic!("unexpected FORS race error: {other}"),
            }
        }
        assert_eq!(granted_slots, (0..MAX_FORS_USES as u8).collect());
        assert_eq!(exhausted_count, 12 - MAX_FORS_USES as usize);

        let verify_store = FileForsLeafStore::open(&dir).unwrap();
        assert_eq!(verify_store.used_signatures(&root).unwrap(), MAX_FORS_USES);

        let _ = fs::remove_dir_all(&dir);
    }
}
