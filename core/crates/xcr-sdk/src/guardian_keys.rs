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

//! **Guardian keys: registering a fresh one** (`docs/QUANTUM_READINESS.md` item 12).
//!
//! A vault guardian key is a hash-based WOTS+/Merkle key with 1,024 one-time signatures. Each
//! one-time key may sign only once, so signing needs the device's durable leaf counter
//! ([`crate::FileLeafStore`]). A wallet restored from its 24 words has no counter, and refuses
//! to sign rather than risk reusing a one-time key (§3.1).
//!
//! This module lets the account register a **fresh** guardian key on the network instead:
//!
//! - **Only the account key can register one.** The registration is signed by the account's
//!   hybrid Schnorr + ML-DSA-65 key, so a stolen guardian key can never replace the guardian,
//!   and it can't stop or delay its own replacement either.
//! - **Fresh means never used anywhere.** The key is derived from the seed, the generation
//!   number and 32 bytes of new randomness kept on this device, so two devices restored from the
//!   same words never end up with the same key. Its leaf counter starts at 0 on this device.
//! - **A replacement waits a day.** The first guardian key an account registers is in force at
//!   once. A later one takes over [`GUARDIAN_ROTATION_DELAY_SECS`] after it was registered; until
//!   then the key it replaces stays in force. Someone who has stolen the 24 words therefore
//!   can't silently swap the guardian before the owner notices: both apps show the change
//!   while it waits.
//! - **Generations only go up.** Each registration names the next generation number and is
//!   refused otherwise, so an old registration can't be replayed, and a key that was ever
//!   registered for the account can't be registered again.
//!
//! The network's record keeps the latest key and the one in force before it, which is all a
//! verifier needs: [`GuardianRecord::key_in_force`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure guardian key derivation and `XCR_GUARDIAN_KEY_V1` record
//!   framing now delegate to `xcr-protocol` (`xcr_crypto::wallet_derivation`), while local
//!   owner-only file I/O and OS randomness remain here.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_crypto::wallet_derivation::{
    GuardianKeyRecord, format_guardian_key_record, fresh_guardian_keypair,
    parse_guardian_key_record, stateless_guardian_keypair,
};
use xcr_crypto::{
    Keypair, OneTimeLeafStore, OneTimeSignError, PublicKey, Signature, SignatureScheme,
    domain_hash_shake256_256,
};
use xcr_primitives::{Address, ChainDomain, Hash32};

pub use xcr_contracts::guardian_keys::*;
pub use xcr_crypto::wallet_derivation::fresh_guardian_seed;

/// The guardian key this device created, as remembered in [`GUARDIAN_KEY_FILE`]. Holds no
/// secret: the key itself is rebuilt from the wallet seed and `device_entropy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceGuardianKey {
    pub generation: u32,
    pub device_entropy: [u8; 32],
    pub root: Hash32,
}

/// File in the wallet's folder that remembers the device's guardian key.
pub const GUARDIAN_KEY_FILE: &str = "guardian-key.txt";

impl DeviceGuardianKey {
    /// Makes a fresh key for `generation` from the seed and new OS randomness.
    pub fn create(master_seed: &[u8; 32], owner: &Address, generation: u32) -> Self {
        let device_entropy = xcr_crypto::os_random_32();
        let kp = fresh_guardian_keypair(master_seed, owner, generation, &device_entropy);
        Self {
            generation,
            device_entropy,
            root: kp.public_key().merkle_root,
        }
    }

    /// Rebuilds the signing key. `None` if `master_seed` isn't the wallet this key belongs to.
    pub fn keypair(&self, master_seed: &[u8; 32], owner: &Address) -> Option<Keypair> {
        let kp = fresh_guardian_keypair(master_seed, owner, self.generation, &self.device_entropy);
        (kp.public_key().merkle_root == self.root).then_some(kp)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::WotsPlusMerkle,
            merkle_root: self.root,
        }
    }

    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join(GUARDIAN_KEY_FILE)
    }

    /// Reads the device's key from `dir`. `Ok(None)` when it has none. A file a newer version of
    /// Credits wrote is refused with [`xcr_secrets::key_file::newer_format_error`] (kind
    /// [`io::ErrorKind::Unsupported`]): a caller must not replace it.
    pub fn load(dir: &Path) -> io::Result<Option<Self>> {
        let path = Self::path_in(dir);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        xcr_secrets::key_file::GUARDIAN_KEY.refuse_newer(&path, text.as_bytes())?;
        let record = parse_guardian_key_record(text.as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed guardian key file")
        })?;
        Ok(Some(Self {
            generation: record.generation,
            device_entropy: record.device_entropy,
            root: record.root,
        }))
    }

    /// Writes the key to `dir` durably and owner-only, replacing any older one. Call it, and
    /// register the key's leaf counter, **before** sending the registration, so a key the network
    /// knows is never one this device has forgotten.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let path = Self::path_in(dir);
        let line = format_guardian_key_record(&GuardianKeyRecord {
            generation: self.generation,
            device_entropy: self.device_entropy,
            root: self.root,
        });
        xcr_secrets::write_owner_only_file(&path, line.as_bytes())
    }

    /// Signs a vault recovery authorization with this key, reserving a one-time key in
    /// `leaf_store` first, so no one-time key is ever used twice.
    pub fn authorize<S: OneTimeLeafStore + ?Sized>(
        &self,
        master_seed: &[u8; 32],
        owner: &Address,
        message: &[u8],
        leaf_store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let mut kp = self.keypair(master_seed, owner).ok_or_else(|| {
            OneTimeSignError::StoreFailed(String::from("guardian key doesn't match this wallet"))
        })?;
        kp.sign_one_time(message, leaf_store)
    }
}

/// File in the wallet's folder that remembers a stateless guardian key descriptor.
pub const STATELESS_GUARDIAN_KEY_FILE: &str = "stateless-guardian-key.txt";

/// Header token of [`STATELESS_GUARDIAN_KEY_FILE`].
pub const STATELESS_GUARDIAN_KEY_MAGIC: &str = "XCR_STATELESS_GUARDIAN_V1";

/// Domain tag for a stateless NIST Level-5 `SLH-DSA-256s` (`0x07`) vault guardian key (`[S5-C4]`).
pub const GUARDIAN_STATELESS_SLH_DSA_256S_TAG: &str = "XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1";

/// Domain tag for a stateless `HybridMlDsa87` vault guardian key.
pub const GUARDIAN_STATELESS_HYBRID87_TAG: &str = "XCR.GUARDIAN.STATELESS_HYBRID87.V1";

/// Domain tag for a stateless `SLH-DSA-128s` vault guardian key.
pub const GUARDIAN_STATELESS_SLH_DSA_TAG: &str = "XCR.GUARDIAN.STATELESS_SLH_DSA.V1";

fn derive_stateless_guardian_keypair(
    scheme: SignatureScheme,
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Option<Keypair> {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => {
            Some(stateless_guardian_keypair(guardian_seed, owner, generation))
        }
        SignatureScheme::SlhDsa256s => {
            let mut derived = domain_hash_shake256_256(
                GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
                &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
            )
            .0;
            let kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, derived);
            xcr_secrets::wipe_bytes(&mut derived);
            Some(kp)
        }
        SignatureScheme::HybridMlDsa87 => {
            let mut derived = domain_hash_shake256_256(
                GUARDIAN_STATELESS_HYBRID87_TAG,
                &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
            )
            .0;
            let kp = Keypair::from_seed(SignatureScheme::HybridMlDsa87, derived);
            xcr_secrets::wipe_bytes(&mut derived);
            Some(kp)
        }
        SignatureScheme::SlhDsa => {
            let mut derived = domain_hash_shake256_256(
                GUARDIAN_STATELESS_SLH_DSA_TAG,
                &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
            )
            .0;
            let kp = Keypair::from_seed(SignatureScheme::SlhDsa, derived);
            xcr_secrets::wipe_bytes(&mut derived);
            Some(kp)
        }
        _ => None,
    }
}

/// **Stateless Post-Quantum Vault Guardian Key** (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`,
/// `SlhDsa`, or NIST Level-5 post-lattice **`SlhDsa256s` (`0x07`)**,
/// `docs/LONG_TERM_SUSTAINABILITY.md` #20, `[S5-C4]`).
///
/// Unlike stateful `WOTS+` guardian trees (`1,024` one-time leaves + mandatory disk counter that
/// exhausts in ~85 years at 1 authorization/month), a stateless guardian key:
/// - Can sign **unlimited** vault recovery / cancellation / inheritance authorizations across
///   1,000+ years (crossing the `1,024` WOTS+ ceiling with zero leaf state),
/// - Recovers cleanly on a brand-new device from `(guardian_seed, owner, generation)` alone
///   without risking one-time key reuse if the previous device's disk was destroyed, and
/// - Supports proactive rotation ([`Self::plan_registration`]) while the previous guardian remains
///   in force during the rotation overlap window (eliminating any unprotected gap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatelessGuardianKey {
    pub generation: u32,
    pub root: Hash32,
    scheme: SignatureScheme,
}

impl StatelessGuardianKey {
    /// Derives a stateless hybrid (`HybridSchnorr25519MlDsa65`) guardian key for `generation`.
    pub fn derive(guardian_seed: &[u8; 32], owner: &Address, generation: u32) -> Self {
        Self::derive_with_scheme(
            SignatureScheme::HybridSchnorr25519MlDsa65,
            guardian_seed,
            owner,
            generation,
        )
        .expect("HybridSchnorr25519MlDsa65 is a supported stateless guardian scheme")
    }

    /// Derives a NIST Level-5 pure hash-based **`SLH-DSA-256s` (`0x07`)** stateless guardian key
    /// immune to both Shor's algorithm and lattice/Module-LWE breaks (`[S5-C4]`, `[S1-E04]`).
    pub fn derive_slh_dsa_256s(guardian_seed: &[u8; 32], owner: &Address, generation: u32) -> Self {
        Self::derive_with_scheme(
            SignatureScheme::SlhDsa256s,
            guardian_seed,
            owner,
            generation,
        )
        .expect("SlhDsa256s is a supported stateless guardian scheme")
    }

    /// Derives a stateless guardian key under an explicit stateless PQ [`SignatureScheme`]
    /// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
    /// Returns `None` for classical, stateful (`WotsPlusMerkle`), or multisig schemes.
    pub fn derive_with_scheme(
        scheme: SignatureScheme,
        guardian_seed: &[u8; 32],
        owner: &Address,
        generation: u32,
    ) -> Option<Self> {
        let kp = derive_stateless_guardian_keypair(scheme, guardian_seed, owner, generation)?;
        Some(Self {
            generation,
            root: kp.public_key().merkle_root,
            scheme,
        })
    }

    /// The signature scheme of this stateless guardian key.
    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The 33-byte protocol [`PublicKey`] representing this guardian key.
    #[inline]
    pub const fn public_key(&self) -> PublicKey {
        PublicKey {
            scheme: self.scheme,
            merkle_root: self.root,
        }
    }

    /// Rebuilds the stateless signing [`Keypair`]. Returns `None` if `guardian_seed` does not
    /// match `self.root` for `(owner, self.generation, self.scheme)`.
    pub fn keypair(&self, guardian_seed: &[u8; 32], owner: &Address) -> Option<Keypair> {
        let kp =
            derive_stateless_guardian_keypair(self.scheme, guardian_seed, owner, self.generation)?;
        (kp.public_key().merkle_root == self.root).then_some(kp)
    }

    /// Signs `message` with a self-contained post-quantum signature (`Signature::Hybrid`,
    /// `Signature::Hybrid87`, or `Signature::SlhDsa` embedding `pk64 || sig29792` for
    /// `SLH-DSA-256s`), requiring **no** local leaf counter file.
    pub fn authorize(
        &self,
        guardian_seed: &[u8; 32],
        owner: &Address,
        message: &[u8],
    ) -> Option<Signature> {
        let mut kp = self.keypair(guardian_seed, owner)?;
        kp.sign_self_contained(message)
    }

    /// Signs `message` using a pre-derived stateless [`Keypair`] (avoiding repeated keygen when
    /// issuing multiple consecutive authorizations). Returns `None` if `kp` does not match
    /// [`Self::public_key`].
    pub fn authorize_with_keypair(&self, kp: &mut Keypair, message: &[u8]) -> Option<Signature> {
        if kp.public_key() != self.public_key() {
            return None;
        }
        kp.sign_self_contained(message)
    }

    /// Verifies a guardian authorization signature directly against this key.
    #[inline]
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        self.public_key().verify(message, sig)
    }

    /// Verifies a guardian authorization signature against an on-chain [`GuardianRecord`] at
    /// `now_unix` (accepting `SLH-DSA-256s`, `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`,
    /// `SlhDsa`, and legacy `WotsPlusMerkle`).
    #[inline]
    pub fn verify_against_record(
        record: &GuardianRecord,
        now_unix: u64,
        message: &[u8],
        sig: &Signature,
    ) -> bool {
        verify_guardian_authorization(record, now_unix, message, sig)
    }

    /// Builds a signed on-chain registration (or proactive zero-gap rotation!) for this stateless
    /// guardian key using `account_seed`'s default hybrid account keypair.
    ///
    /// When `current_record` is `Some(...)`, schedules activation after
    /// [`GUARDIAN_ROTATION_DELAY_SECS`] while the existing guardian stays in force (zero
    /// unprotected window) and validates generation monotonicity and non-reuse locally.
    pub fn plan_registration(
        &self,
        chain: &ChainDomain,
        account_seed: &[u8; 32],
        current_record: Option<&GuardianRecord>,
        now_unix: u64,
    ) -> Result<SignedGuardianRegistration, GuardianError> {
        let mut kp = crate::wallet_keys::account_keypair(account_seed);
        let owner = kp.address();
        self.plan_registration_with_keypair(chain, &owner, &mut kp, current_record, now_unix)
    }

    /// Builds a signed on-chain guardian registration (or proactive zero-gap rotation) using an
    /// explicit `owner` address and active stateless PQ `account_kp` (supporting accounts rotated
    /// to `SLH-DSA-256s` `0x07` or `HybridMlDsa87`).
    pub fn plan_registration_with_keypair(
        &self,
        chain: &ChainDomain,
        owner: &Address,
        account_kp: &mut Keypair,
        current_record: Option<&GuardianRecord>,
        now_unix: u64,
    ) -> Result<SignedGuardianRegistration, GuardianError> {
        let active_from_unix = GuardianRecord::start_time_for(current_record, now_unix);
        let _preview = GuardianRecord::after_registration(
            current_record,
            self.generation,
            self.root,
            active_from_unix,
        )?;
        let tx_id =
            guardian_register_digest(chain, owner, self.generation, &self.root, active_from_unix);
        let sig = account_kp
            .sign_self_contained(tx_id.as_bytes())
            .map(|s| s.to_bytes())
            .ok_or(GuardianError::EmptyKey)?;
        Ok(SignedGuardianRegistration {
            tx_id,
            owner: *owner,
            owner_pubkey: account_kp.public_key(),
            generation: self.generation,
            new_root: self.root,
            active_from_unix,
            sig,
        })
    }

    /// Canonical path to [`STATELESS_GUARDIAN_KEY_FILE`] inside `dir`.
    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join(STATELESS_GUARDIAN_KEY_FILE)
    }

    /// Persists this stateless guardian descriptor owner-only (`0600` / protected NTFS ACL).
    /// Holds no secret material: the signing key is deterministically rebuilt from `guardian_seed`.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let path = Self::path_in(dir);
        let line = format!(
            "{STATELESS_GUARDIAN_KEY_MAGIC} {} {} {}\n",
            self.generation,
            self.scheme as u8,
            crate::hex::hex_encode(self.root.as_bytes()),
        );
        xcr_secrets::write_owner_only_file(&path, line.as_bytes())
    }

    /// Loads a persisted stateless guardian descriptor from `dir` via owner-only bounded I/O.
    /// Returns `Ok(None)` when no stateless guardian file exists yet.
    pub fn load(dir: &Path) -> io::Result<Option<Self>> {
        let path = Self::path_in(dir);
        let raw = match xcr_secrets::read_owner_only_file_capped(&path, 1_024) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let text = std::str::from_utf8(&raw).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed stateless guardian key file (invalid UTF-8)",
            )
        })?;
        let mut parts = text.split_whitespace();
        if parts.next() != Some(STATELESS_GUARDIAN_KEY_MAGIC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed stateless guardian key file header",
            ));
        }
        let generation = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid guardian generation")
            })?;
        let scheme_byte = parts
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid guardian scheme byte")
            })?;
        let scheme = SignatureScheme::from_u8(scheme_byte)
            .filter(|s| xcr_crypto::is_agile_pq_scheme(*s))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported stateless guardian signature scheme",
                )
            })?;
        let root_bytes: [u8; 32] = parts
            .next()
            .and_then(crate::hex::hex_decode_array)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid guardian root"))?;
        if parts.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing tokens in stateless guardian key file",
            ));
        }
        Ok(Some(Self {
            generation,
            root: Hash32::from_bytes(root_bytes),
            scheme,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(b: u8) -> Hash32 {
        Hash32::from_bytes([b; 32])
    }

    #[test]
    fn first_key_is_in_force_at_once_and_a_replacement_waits_a_day() {
        let t0 = 1_900_000_000;
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        assert_eq!(first.key_in_force(t0), Some(root(1)));
        assert!(!first.is_waiting(t0));

        let start = GuardianRecord::start_time_for(Some(&first), t0 + 100);
        assert_eq!(start, t0 + 100 + GUARDIAN_ROTATION_DELAY_SECS);
        let second = GuardianRecord::after_registration(Some(&first), 2, root(2), start).unwrap();
        assert_eq!(second.previous_root, root(1));
        // The old key stays in force until the new one takes over.
        assert_eq!(second.key_in_force(start - 1), Some(root(1)));
        assert!(second.is_waiting(start - 1));
        assert_eq!(second.key_in_force(start), Some(root(2)));
    }

    #[test]
    fn a_replacement_registered_while_another_waits_replaces_the_waiting_one() {
        let t0 = 1_900_000_000;
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        let s2 = t0 + 60 + GUARDIAN_ROTATION_DELAY_SECS;
        let second = GuardianRecord::after_registration(Some(&first), 2, root(2), s2).unwrap();
        // Sent an hour later, while key 2 still waits: key 1 stays in force, key 2 never does.
        let s3 = s2 + 3_600;
        let third = GuardianRecord::after_registration(Some(&second), 3, root(3), s3).unwrap();
        assert_eq!(third.previous_root, root(1));
        assert_eq!(third.key_in_force(s2 + 10), Some(root(1)));
        assert_eq!(third.key_in_force(s3), Some(root(3)));
    }

    #[test]
    fn registrations_must_name_the_next_generation_and_a_new_key() {
        let t0 = 1_900_000_000;
        assert_eq!(
            GuardianRecord::after_registration(None, 2, root(1), t0),
            Err(GuardianError::WrongGeneration { expected: 1 })
        );
        assert_eq!(
            GuardianRecord::after_registration(None, 1, Hash32::ZERO, t0),
            Err(GuardianError::EmptyKey)
        );
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        let later = t0 + GUARDIAN_ROTATION_DELAY_SECS;
        // Replaying generation 1, or re-registering the same key, is refused.
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 1, root(9), later),
            Err(GuardianError::WrongGeneration { expected: 2 })
        );
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 2, root(1), later),
            Err(GuardianError::KeyAlreadyUsed)
        );
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 2, root(2), t0),
            Err(GuardianError::StartsTooEarly)
        );
    }

    #[test]
    fn start_time_must_match_the_clock() {
        let now = 1_900_000_000;
        assert!(GuardianRecord::check_start_time(None, now + 30, now).is_ok());
        assert!(GuardianRecord::check_start_time(None, now + 3_600, now).is_err());
        let rec = GuardianRecord::after_registration(None, 1, root(1), now).unwrap();
        // A replacement claiming to start now is refused: it must wait a day.
        assert!(GuardianRecord::check_start_time(Some(&rec), now, now).is_err());
        assert!(
            GuardianRecord::check_start_time(Some(&rec), now + GUARDIAN_ROTATION_DELAY_SECS, now)
                .is_ok()
        );
    }

    #[test]
    fn only_the_account_key_can_register_and_guardian_signatures_verify_against_the_record() {
        let seed = [0x61; 32];
        let owner = crate::wallet_keys::account_keypair(&seed).address();
        let t0 = 1_900_000_000;

        let dir = std::env::temp_dir().join(format!("xcr-guardian-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = DeviceGuardianKey::create(&seed, &owner, 1);
        key.save(&dir).unwrap();
        assert_eq!(DeviceGuardianKey::load(&dir).unwrap(), Some(key));
        // A key file a newer version wrote is refused, so no caller replaces it.
        let path = DeviceGuardianKey::path_in(&dir);
        let saved = fs::read(&path).unwrap();
        fs::write(&path, b"XCR_GUARDIAN_KEY_V2 1 a b c\n").unwrap();
        let err = DeviceGuardianKey::load(&dir).unwrap_err();
        assert!(xcr_secrets::key_file::is_newer_format_error(&err), "{err}");
        fs::write(&path, saved).unwrap();
        // Another device restored from the same words makes a different key.
        assert_ne!(DeviceGuardianKey::create(&seed, &owner, 1).root, key.root);

        let reg = sign_guardian_registration(&crate::TEST_CHAIN, &seed, 1, key.root, t0);
        assert_eq!(reg.owner, owner);
        assert!(verify_guardian_registration_sig(
            &reg.owner,
            &reg.owner_pubkey,
            &reg.tx_id,
            &reg.sig
        ));
        // The guardian key can't sign its own replacement: wrong scheme, wrong address.
        let mut store = crate::FileLeafStore::open(dir.join("leaves")).unwrap();
        store.register_new_key(&key.root).unwrap();
        let forged = key
            .authorize(&seed, &owner, reg.tx_id.as_bytes(), &mut store)
            .unwrap();
        assert!(!verify_guardian_registration_sig(
            &owner,
            &key.public_key(),
            &reg.tx_id,
            &forged.to_bytes()
        ));

        let record = GuardianRecord::after_registration(None, 1, key.root, t0).unwrap();
        let sig = key
            .authorize(&seed, &owner, b"recover the vault", &mut store)
            .unwrap();
        assert!(verify_guardian_authorization(
            &record,
            t0,
            b"recover the vault",
            &sig
        ));
        assert!(!verify_guardian_authorization(
            &record,
            t0,
            b"something else",
            &sig
        ));
        // The wrong wallet can't use the key.
        assert!(key.keypair(&[0x62; 32], &owner).is_none());
        let _ = fs::remove_dir_all(&dir);

        // Stateless post-quantum guardian key (#20) signs unlimited times with zero leaf counter:
        let guardian_seed = [0x99; 32];
        let stateless = StatelessGuardianKey::derive(&guardian_seed, &owner, 1);
        let stateless_rec =
            GuardianRecord::after_registration(None, 1, stateless.root, t0).unwrap();
        let sig1 = stateless
            .authorize(&guardian_seed, &owner, b"vault-cancel-1")
            .unwrap();
        let sig2 = stateless
            .authorize(&guardian_seed, &owner, b"vault-cancel-2")
            .unwrap();
        assert!(verify_guardian_authorization(
            &stateless_rec,
            t0,
            b"vault-cancel-1",
            &sig1
        ));
        assert!(verify_guardian_authorization(
            &stateless_rec,
            t0,
            b"vault-cancel-2",
            &sig2
        ));
        assert!(stateless.authorize(&[0x44; 32], &owner, b"wrong").is_none());
    }

    #[test]
    fn stateless_guardian_slh_dsa_256s_and_over_2000_authorizations_cross_wots_ceiling() {
        let account_seed = [0x71; 32];
        let guardian_seed = [0x82; 32];
        let owner = crate::wallet_keys::account_keypair(&account_seed).address();
        let t0 = 1_900_000_000u64;

        // 1. Derive NIST Level-5 `SLH-DSA-256s` (`0x07`) stateless guardian key (Gen 1) & persist.
        let slh_g1 = StatelessGuardianKey::derive_slh_dsa_256s(&guardian_seed, &owner, 1);
        assert_eq!(slh_g1.scheme(), SignatureScheme::SlhDsa256s);
        assert_eq!(slh_g1.public_key().scheme, SignatureScheme::SlhDsa256s);

        let dir =
            std::env::temp_dir().join(format!("xcr-stateless-guardian-slh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        slh_g1.save(&dir).unwrap();
        assert_eq!(StatelessGuardianKey::load(&dir).unwrap(), Some(slh_g1));
        let _ = fs::remove_dir_all(&dir);

        // 2. Register Gen 1 immediately, then proactively rotate to Gen 2 with zero unprotected gap.
        let reg1 = slh_g1
            .plan_registration(&crate::TEST_CHAIN, &account_seed, None, t0)
            .unwrap();
        assert!(verify_guardian_registration_sig(
            &reg1.owner,
            &reg1.owner_pubkey,
            &reg1.tx_id,
            &reg1.sig
        ));
        let rec1 = GuardianRecord::after_registration(
            None,
            reg1.generation,
            reg1.new_root,
            reg1.active_from_unix,
        )
        .unwrap();
        assert_eq!(rec1.key_in_force(t0), Some(slh_g1.root));

        let slh_g2 = StatelessGuardianKey::derive_slh_dsa_256s(&guardian_seed, &owner, 2);
        assert_ne!(slh_g2.root, slh_g1.root);
        let t_rot = t0 + 1_000;
        let reg2 = slh_g2
            .plan_registration(&crate::TEST_CHAIN, &account_seed, Some(&rec1), t_rot)
            .unwrap();
        assert_eq!(reg2.active_from_unix, t_rot + GUARDIAN_ROTATION_DELAY_SECS);
        let rec2 = GuardianRecord::after_registration(
            Some(&rec1),
            reg2.generation,
            reg2.new_root,
            reg2.active_from_unix,
        )
        .unwrap();

        // 3. Sign & verify real FIPS 205 `SLH-DSA-256s` (`0x07`) guardian authorizations across
        //    Gen 1 (during the 7-day rotation delay -> zero unprotected gap!) and Gen 2 (after
        //    takeover), including authorization indices past the 1,024 WOTS+ ceiling (`#2048`),
        //    with zero leaf counter file.
        let mut kp1 = slh_g1.keypair(&guardian_seed, &owner).unwrap();
        let mut kp2 = slh_g2.keypair(&guardian_seed, &owner).unwrap();
        let (sig_g1_a, sig_g1_b, sig_g2) = std::thread::scope(|s| {
            let mut kp1_clone = kp1.try_clone().unwrap();
            let h1 = s.spawn(move || {
                slh_g1
                    .authorize_with_keypair(&mut kp1, b"vault-auth-#0001")
                    .unwrap()
            });
            let h2 = s.spawn(move || {
                slh_g1
                    .authorize_with_keypair(&mut kp1_clone, b"vault-auth-#2048")
                    .unwrap()
            });
            let h3 = s.spawn(move || {
                slh_g2
                    .authorize_with_keypair(&mut kp2, b"vault-auth-gen2-#2049")
                    .unwrap()
            });
            (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap())
        });
        assert_eq!(
            sig_g1_a.to_bytes().len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );
        assert!(slh_g1.verify(b"vault-auth-#0001", &sig_g1_a));
        assert!(slh_g1.verify(b"vault-auth-#2048", &sig_g1_b));
        assert!(!slh_g1.verify(b"tampered", &sig_g1_a));

        // During the 7-day overlap window, Gen 1 stays in force and Gen 2 is not yet active:
        let during_delay = reg2.active_from_unix - 1;
        assert!(StatelessGuardianKey::verify_against_record(
            &rec2,
            during_delay,
            b"vault-auth-#0001",
            &sig_g1_a
        ));
        assert!(StatelessGuardianKey::verify_against_record(
            &rec2,
            during_delay,
            b"vault-auth-#2048",
            &sig_g1_b
        ));
        assert!(!StatelessGuardianKey::verify_against_record(
            &rec2,
            during_delay,
            b"vault-auth-gen2-#2049",
            &sig_g2
        ));
        // At takeover, Gen 2 is seamlessly in force with zero unprotected gap:
        assert!(StatelessGuardianKey::verify_against_record(
            &rec2,
            reg2.active_from_unix,
            b"vault-auth-gen2-#2049",
            &sig_g2
        ));
        assert!(!StatelessGuardianKey::verify_against_record(
            &rec2,
            reg2.active_from_unix,
            b"vault-auth-#0001",
            &sig_g1_a
        ));
        assert!(slh_g1.keypair(&[0xFF; 32], &owner).is_none());

        // 4. Prove `StatelessGuardianKey` signs > 2,000 (`2,048`) consecutive distinct
        //    post-quantum authorizations effortlessly — 2x the 1,024-leaf WOTS+ exhaustion
        //    ceiling — with zero leaf counter and every signature verified against `GuardianRecord`!
        const CONSECUTIVE_AUTHS: usize = 2_048;
        let hybrid_guardian = StatelessGuardianKey::derive(&guardian_seed, &owner, 3);
        let hybrid_rec =
            GuardianRecord::after_registration(None, 1, hybrid_guardian.root, t0).unwrap();
        let mut hybrid_kp = hybrid_guardian.keypair(&guardian_seed, &owner).unwrap();
        for i in 0..CONSECUTIVE_AUTHS {
            let msg = format!("stateless-guardian-auth-{i:04}");
            let sig = hybrid_guardian
                .authorize_with_keypair(&mut hybrid_kp, msg.as_bytes())
                .expect("stateless guardian never exhausts leaves");
            assert!(
                StatelessGuardianKey::verify_against_record(&hybrid_rec, t0, msg.as_bytes(), &sig),
                "authorization #{i} failed verification"
            );
        }
    }

    #[test]
    #[ignore = "stress test: runs 2,048 full FIPS 205 SLH-DSA-256s signatures (~3.5s/sig/core)"]
    fn stateless_guardian_slh_dsa_256s_2048_signatures_stress() {
        let guardian_seed = [0x83; 32];
        let owner = crate::wallet_keys::account_keypair(&[0x72; 32]).address();
        let t0 = 1_900_000_000u64;
        let slh = StatelessGuardianKey::derive_slh_dsa_256s(&guardian_seed, &owner, 1);
        let rec = GuardianRecord::after_registration(None, 1, slh.root, t0).unwrap();
        let base_kp = slh.keypair(&guardian_seed, &owner).unwrap();
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let total = 2_048usize;
        let per_thread = total.div_ceil(threads);
        std::thread::scope(|s| {
            for t in 0..threads {
                let start = t * per_thread;
                let end = (start + per_thread).min(total);
                if start >= end {
                    continue;
                }
                let mut kp = base_kp.try_clone().unwrap();
                s.spawn(move || {
                    for i in start..end {
                        let msg = format!("slh-256s-auth-{i:04}");
                        let sig = slh.authorize_with_keypair(&mut kp, msg.as_bytes()).unwrap();
                        assert!(StatelessGuardianKey::verify_against_record(
                            &rec,
                            t0,
                            msg.as_bytes(),
                            &sig
                        ));
                    }
                });
            }
        });
    }
}
