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

//! The node's own identity key and its node wallet: created on first run, loaded afterwards.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: On-disk `XCRNKEY1` (`node_identity.bin`), `XCRSEED1` (`node.wallet`),
//!   `pay_to.pub`, and `XCRPOL01` (`pay_to.policy`) pure binary codecs and policy verification/selection
//!   now delegate to `xcr_state::disk_formats`, while owner-only file I/O, refuse-newer guards, and
//!   ledger-backed reward resolution remain here.

use super::*;
pub use xcr_contracts::reward_policy::{
    MAX_REWARD_POLICY_TARGETS, PAY_TO_FILE, PAY_TO_POLICY_FILE, REWARD_POLICY_DOMAIN, RewardTarget,
    RewardTargetSpec, SignedRewardPolicy, pay_to_bytes, pay_to_handle_bytes, pay_to_pubkey,
    pay_to_target, reward_policy_digest,
};
use xcr_secrets::key_file::{NODE_IDENTITY, PLAIN_WALLET, SEALED_WALLET};
pub(super) use xcr_state::disk_formats::NODE_WALLET_FILE;
use xcr_state::disk_formats::{
    NODE_IDENTITY_FILE, decode_node_key_file, decode_wallet_seed_file, encode_node_key_file,
    encode_wallet_seed_file,
};
#[cfg(test)]
pub(super) use xcr_state::disk_formats::{NODE_KEY_MAGIC, WALLET_FILE_MAGIC};

/// Loads this node's peer and validator identity, or makes one.
///
/// An identity made by an earlier build is guessable (`docs/QUANTUM_READINESS.md` §3.4): anyone
/// could sign votes as this validator. It holds no money and committees are elected afresh each
/// epoch, so it is replaced automatically; the old file is kept beside it for reference.
///
/// The magic is the format's version ([`xcr_secrets::key_file::NODE_IDENTITY`]). A file a newer
/// version wrote is refused and left as it is (the node does not start); a file that is not an
/// identity at all is moved aside to `node_identity.unreadable.bin`, never overwritten. The key
/// is written so only this user can read it ([`xcr_secrets::write_owner_only_file`]). A key an
/// older build left readable by others is rewritten the same way the next time it loads.
/// Loads this node's peer/validator identity and master seed, or creates one.
pub(super) fn load_or_create_node_identity_with_seed(
    data_dir: &Path,
) -> io::Result<(PeerIdentity, [u8; 32])> {
    let key_path = data_dir.join(NODE_IDENTITY_FILE);
    if key_path.exists() {
        let raw = fs::read(&key_path)?;
        NODE_IDENTITY.refuse_newer(&key_path, &raw)?;
        if let Some(seed) = decode_node_key_file(&raw) {
            if xcr_secrets::is_current_seed(&seed) {
                if !xcr_secrets::is_owner_only(&key_path) {
                    xcr_secrets::write_owner_only_file(&key_path, &raw)?;
                }
                return Ok((PeerIdentity::from_seed(seed), seed));
            }
            let old = data_dir.join("node_identity.earlier-build.bin");
            fs::rename(&key_path, &old)?;
            println!(
                "Replaced this node's identity: it was made by an earlier build and could be guessed. The old key is in {}.",
                old.display()
            );
        } else {
            let aside = data_dir.join("node_identity.unreadable.bin");
            xcr_durable_fs::rename_durably(&key_path, &aside)?;
            println!(
                "{} could not be read, so this node has a new identity. The old file is in {}.",
                key_path.display(),
                aside.display()
            );
        }
    }
    let seed = xcr_secrets::new_master_seed();
    let out = encode_node_key_file(&seed);
    xcr_secrets::write_owner_only_file(&key_path, &out)?;
    Ok((PeerIdentity::from_seed(seed), seed))
}

pub(super) fn load_or_create_node_identity(data_dir: &Path) -> io::Result<PeerIdentity> {
    Ok(load_or_create_node_identity_with_seed(data_dir)?.0)
}

/// Builds the node's suite-agile Handshake V4 identity matching the operator's configured scheme
/// (`XCR_NODE_HANDSHAKE_SCHEME`: `slh-dsa-256s` | `slh-dsa` | `hybrid-mldsa87` | `hybrid65`),
/// defaulting to [`SignatureScheme::HybridSchnorr25519MlDsa65`] (`Item 10`).
pub(super) fn agile_identity_for_seed(
    seed: [u8; 32],
    fallback: &PeerIdentity,
) -> (xcr_crypto::AgilePeerIdentity, bool) {
    let configured_scheme = std::env::var("XCR_NODE_HANDSHAKE_SCHEME")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    let (scheme, prefer_v4) = match configured_scheme.as_deref() {
        Some("slh-dsa-256s" | "slh_dsa_256s" | "slhdsa256s") => (SignatureScheme::SlhDsa256s, true),
        Some("slh-dsa" | "slh_dsa" | "slhdsa") => (SignatureScheme::SlhDsa, true),
        Some("hybrid-mldsa87" | "hybrid_mldsa87" | "mldsa87") => {
            (SignatureScheme::HybridMlDsa87, true)
        }
        Some("hybrid65" | "hybrid-mldsa65") => (SignatureScheme::HybridSchnorr25519MlDsa65, true),
        _ => (
            SignatureScheme::HybridSchnorr25519MlDsa65,
            std::env::var_os("XCR_PREFER_HANDSHAKE_V4").is_some_and(|v| v == "1"),
        ),
    };
    let agile = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(seed, scheme)
        .unwrap_or_else(|| xcr_crypto::AgilePeerIdentity::from_peer_identity(fallback));
    (agile, prefer_v4)
}

const EARLIER_NODE_WALLET_FILE: &str = "miner.wallet";

/// Loads or creates `<data_dir>/node.wallet` in standard `XCRSEED1` format so the node can
/// spend the epoch rewards it earned before a person's wallet was named.
///
/// A file left as `miner.wallet` is renamed to `node.wallet` when that name is free. The seed
/// is the same, so the coins stay. A node wallet made by an earlier build is guessable. It may
/// hold rewards, so it is never replaced silently: on mainnet the node refuses to earn into it,
/// and elsewhere it warns. One a newer version wrote is refused with an upgrade message and left
/// as it is. A new one is written owner-only and atomically
/// ([`xcr_secrets::write_owner_only_file`]).
pub(super) fn load_or_create_node_wallet_pubkey(
    data_dir: &Path,
    network: NetworkProfile,
) -> io::Result<PublicKey> {
    let current = data_dir.join(NODE_WALLET_FILE);
    let earlier = data_dir.join(EARLIER_NODE_WALLET_FILE);
    let wallet_path = if !current.exists() && earlier.exists() {
        match fs::rename(&earlier, &current) {
            Ok(()) => current,
            Err(_) => earlier,
        }
    } else {
        current
    };
    let master = if wallet_path.exists() {
        let raw = fs::read(&wallet_path)?;
        PLAIN_WALLET.refuse_newer(&wallet_path, &raw)?;
        SEALED_WALLET.refuse_newer(&wallet_path, &raw)?;
        let Some(seed) = decode_wallet_seed_file(&raw) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupted node.wallet header",
            ));
        };
        if !xcr_secrets::is_current_seed(&seed) {
            let fix = format!(
                "{} was made by an earlier build and its key can be guessed. Move its money with `xcr-cli move-wallet --wallet {} --new-wallet <new file>`, then delete it so the node makes a new one",
                wallet_path.display(),
                wallet_path.display()
            );
            if network == NetworkProfile::Mainnet {
                return Err(io::Error::new(io::ErrorKind::InvalidData, fix));
            }
            println!("Warning: {fix}.");
        }
        seed
    } else {
        let seed = xcr_secrets::new_master_seed();
        let buf = encode_wallet_seed_file(&seed);
        xcr_secrets::write_owner_only_file(&wallet_path, &buf)?;
        seed
    };
    // The key for this network ([`xcr_secrets::network_seed`]): `xcr-cli --testnet` (or `--devnet`)
    // spends from the same file with the same key.
    let account_seed =
        xcr_contracts::keys::account_secret(&xcr_secrets::network_seed(&master, network));
    Ok(Keypair::from_seed(xcr_contracts::keys::ACCOUNT_SCHEME, account_seed).public_key())
}

/// Reads the 32-byte master seed from `<data_dir>/node.wallet` (`XCRSEED1` 8-byte header + 32-byte
/// seed), returning `Ok(None)` when no node wallet file exists yet so the local owner wallet can
/// sweep early Epoch-0+ rewards earned before a personal reward destination was configured.
pub fn load_node_wallet_seed(data_dir: &Path) -> io::Result<Option<[u8; 32]>> {
    let current = data_dir.join(NODE_WALLET_FILE);
    let earlier = data_dir.join(EARLIER_NODE_WALLET_FILE);
    let wallet_path = if current.exists() {
        current
    } else if earlier.exists() {
        earlier
    } else {
        return Ok(None);
    };
    let raw = fs::read(&wallet_path)?;
    PLAIN_WALLET.refuse_newer(&wallet_path, &raw)?;
    SEALED_WALLET.refuse_newer(&wallet_path, &raw)?;
    let Some(seed) = decode_wallet_seed_file(&raw) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted node.wallet header",
        ));
    };
    Ok(Some(seed))
}

/// Maximum size accepted for `<data_dir>/pay_to.pub` (`NODE-H6`).
const MAX_PAY_TO_FILE_BYTES: usize = 1024;
/// Maximum size accepted for `<data_dir>/pay_to.policy` (`NODE-H6`).
const MAX_PAY_TO_POLICY_BYTES: usize = 64 * 1024;

/// Reads `<data_dir>/pay_to.pub` via owner-only bounded read as either a 33-byte [`PublicKey`]
/// or a UTF-8 `@handle.xcr` target (`NODE-H6`).
pub fn read_pay_to_target(data_dir: &Path) -> Option<RewardTarget> {
    let raw = xcr_secrets::read_owner_only_file_capped(
        &data_dir.join(PAY_TO_FILE),
        MAX_PAY_TO_FILE_BYTES,
    )
    .ok()?;
    pay_to_target(&raw)
}

/// Loads and cryptographically verifies `<data_dir>/pay_to.policy` via owner-only bounded read
/// (`NODE-H6`), returning `Ok(None)` strictly when the file is absent and failing closed on
/// symlinks, permissive ACLs, oversized files, or invalid signatures.
pub fn load_reward_policy_from_dir(data_dir: &Path) -> io::Result<Option<SignedRewardPolicy>> {
    let path = data_dir.join(PAY_TO_POLICY_FILE);
    let raw = match xcr_secrets::read_owner_only_file_capped(&path, MAX_PAY_TO_POLICY_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    SignedRewardPolicy::from_bytes(&raw)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message()))
}

/// Verifies and persists `policy` to `<data_dir>/pay_to.policy` with owner-only permissions.
///
/// Fails closed (`NODE-H6`): if `<data_dir>/pay_to.policy` already exists and is corrupt,
/// unreadable, or tampered, refuses to overwrite it. When an existing valid `pay_to.policy` is
/// on disk, updates are refused with [`io::ErrorKind::PermissionDenied`] unless
/// `policy.owner_pubkey == existing.owner_pubkey` and `policy.revision > existing.revision`.
pub fn save_reward_policy_to_dir(data_dir: &Path, policy: &SignedRewardPolicy) -> io::Result<()> {
    if !policy.verify() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid reward policy or signature",
        ));
    }
    fs::create_dir_all(data_dir)?;
    if let Some(existing) = load_reward_policy_from_dir(data_dir)? {
        if policy.owner_pubkey != existing.owner_pubkey {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pay_to.policy is owned by another account and cannot be overwritten",
            ));
        }
        if policy.revision <= existing.revision {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pay_to.policy revision must be strictly greater than existing revision",
            ));
        }
    }
    let path = data_dir.join(PAY_TO_POLICY_FILE);
    xcr_secrets::write_owner_only_file(&path, &policy.to_bytes())
}

/// Preserves the canonical genesis [`PublicKey`] whose `to_address()` equals the target account
/// address (`C-C07`).
///
/// `xcr_epoch_kernel::seal_apply_plan::reward_upserts` computes `rew_addr = rew_pk.to_address()`
/// and automatically preserves `ledger.key_records.get(&rew_addr).active_pubkey` (including
/// rotated `SLH-DSA-256s` spend keys!) on the credited account. Substituting `account.public_key`
/// or `record.active_pubkey` here would hash the rotated key into a brand-new orphan address and
/// strand 100% of mining rewards!
fn canonical_reward_pubkey_for_key(ledger: &PersistentLedger, pk: &PublicKey) -> PublicKey {
    let direct = pk.to_address();
    if ledger.accounts.contains_key(&direct) || ledger.key_records.contains_key(&direct) {
        return *pk;
    }
    // If the operator accidentally supplied a rotated active spend key directly, resolve its
    // canonical genesis account address through `ledger.canonical_account_for_pubkey` (`CR-09`)
    // and recover the canonical genesis `PublicKey` when an on-chain handle records
    // `(owner, owner_pubkey)` with `owner_pubkey.to_address() == owner` (NEVER substituting
    // `record.active_pubkey` / `account.public_key`, which would hash to an orphan address!).
    let genesis_addr = ledger.canonical_account_for_pubkey(pk);
    if let Some(handle) = ledger
        .handles
        .values()
        .find(|h| h.owner == genesis_addr && h.owner_pubkey.to_address() == genesis_addr)
    {
        return handle.owner_pubkey;
    }
    *pk
}

/// Resolves the ledger account address currently controlled by reward key `pk` (honoring canonical
/// genesis keys first, then rotated `key_records` active spend keys, `CR-09`).
#[allow(dead_code)]
pub(super) fn reward_account_address_for_pubkey(
    ledger: &PersistentLedger,
    pk: &PublicKey,
) -> Address {
    ledger.canonical_account_for_pubkey(pk)
}

fn resolve_target_in_ledger(
    target: &RewardTarget,
    ledger: &PersistentLedger,
    unsettled_handle_fallback: &PublicKey,
) -> PublicKey {
    match target {
        RewardTarget::Pubkey(pk) => canonical_reward_pubkey_for_key(ledger, pk),
        RewardTarget::Handle(norm) => {
            if let Some(handle) = ledger.handles.get(norm) {
                // `C-C07`: ALWAYS return the handle's canonical genesis `owner_pubkey` whose
                // `to_address() == handle.owner`, NEVER replacing it with a rotated
                // `account.public_key` / `record.active_pubkey`!
                if handle.owner_pubkey.to_address() == handle.owner {
                    handle.owner_pubkey
                } else {
                    canonical_reward_pubkey_for_key(ledger, &handle.owner_pubkey)
                }
            } else {
                canonical_reward_pubkey_for_key(ledger, unsettled_handle_fallback)
            }
        }
    }
}

/// Resolves the reward account [`PublicKey`] for `epoch` against `data_dir` and `ledger` while
/// pinning `(owner_pubkey, monotonic revision)` once a valid `pay_to.policy` has been observed
/// (`NODE-H6`).
///
/// Fails closed with `Err(...)` whenever:
/// - `pay_to.policy` exists but is corrupt, non-owner-only, or carries an invalid signature;
/// - a pinned `pay_to.policy` disappears (preventing downgrade to unauthenticated `pay_to.pub` or
///   `node.wallet`);
/// - a replacement `pay_to.policy` switches `owner_pubkey` or rolls back `revision`.
pub(super) fn resolve_epoch_reward_pubkey_pinned(
    data_dir: &Path,
    epoch: EpochId,
    ledger: &PersistentLedger,
    fallback_node_pubkey: &PublicKey,
    pinned_policy: &mut Option<(PublicKey, u64)>,
) -> io::Result<PublicKey> {
    match load_reward_policy_from_dir(data_dir)? {
        Some(policy) => {
            if let Some((pinned_owner, pinned_rev)) = *pinned_policy {
                if policy.owner_pubkey != pinned_owner {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "pay_to.policy owner_pubkey changed from pinned owner",
                    ));
                }
                if policy.revision < pinned_rev {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "pay_to.policy revision rolled back below pinned revision",
                    ));
                }
            }
            let Some(spec) = policy.select_target(epoch) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pay_to.policy selected no target",
                ));
            };
            *pinned_policy = Some((policy.owner_pubkey, policy.revision));
            Ok(resolve_target_in_ledger(
                &spec.target,
                ledger,
                &policy.owner_pubkey,
            ))
        }
        None => {
            if pinned_policy.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pinned pay_to.policy was removed; refusing unauthenticated downgrade",
                ));
            }
            if let Some(target) = read_pay_to_target(data_dir) {
                return Ok(resolve_target_in_ledger(
                    &target,
                    ledger,
                    fallback_node_pubkey,
                ));
            }
            Ok(*fallback_node_pubkey)
        }
    }
}

/// Resolves the reward account [`PublicKey`] for `epoch` against `data_dir` and `ledger`:
/// 1. Valid [`PAY_TO_POLICY_FILE`] (`SignedRewardPolicy`): selects the epoch's weighted target and
///    resolves `Pubkey` / `@handle.xcr` against `ledger` (falling back to `policy.owner_pubkey`
///    while a handle is not yet settled in `ledger`).
/// 2. Else [`PAY_TO_FILE`]: resolves 33-byte `PublicKey` or UTF-8 `@handle.xcr` against `ledger`
///    (falling back to `fallback_node_pubkey` while a handle is not yet settled).
/// 3. Else `*fallback_node_pubkey` (`node.wallet`).
///
/// Fails closed if `pay_to.policy` is present but corrupt/tampered (does NOT fall back to
/// `pay_to.pub` — returns `*fallback_node_pubkey` only when no policy exists or after logging).
pub fn resolve_epoch_reward_pubkey(
    data_dir: &Path,
    epoch: EpochId,
    ledger: &PersistentLedger,
    fallback_node_pubkey: &PublicKey,
) -> PublicKey {
    let mut unpinned = None;
    match resolve_epoch_reward_pubkey_pinned(
        data_dir,
        epoch,
        ledger,
        fallback_node_pubkey,
        &mut unpinned,
    ) {
        Ok(pk) => pk,
        Err(e) => {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "SECURITY",
                &format!("refusing corrupt pay_to.policy: {e}"),
            );
            *fallback_node_pubkey
        }
    }
}

#[cfg(test)]
mod pay_to_tests {
    use super::*;
    use xcr_wal_store::StoredOnchainHandle;

    fn temp_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "xcr_node_reward_policy_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_pay_to_file_roundtrips_and_a_damaged_one_is_refused() {
        let pk = Keypair::from_seed(xcr_contracts::keys::ACCOUNT_SCHEME, [0x41; 32]).public_key();
        let bytes = pay_to_bytes(&pk);
        assert_eq!(pay_to_pubkey(&bytes), Some(pk));
        assert_eq!(pay_to_target(&bytes), Some(RewardTarget::Pubkey(pk)));
        assert_eq!(bytes.len(), 33);
        assert!(pay_to_pubkey(&[]).is_none());
        assert!(pay_to_pubkey(&[0u8; 33]).is_none());
        assert!(pay_to_pubkey(&[0u8; 32]).is_none());
        let mut flipped = bytes;
        flipped[1] ^= 1;
        assert_ne!(pay_to_pubkey(&flipped), Some(pk));

        let handle_bytes = pay_to_handle_bytes("@Alice.XCR").expect("valid handle");
        assert_eq!(handle_bytes, b"@alice.xcr");
        assert!(pay_to_pubkey(&handle_bytes).is_none());
        assert_eq!(
            pay_to_target(&handle_bytes),
            Some(RewardTarget::Handle("alice".to_owned()))
        );
        assert!(pay_to_handle_bytes("ab").is_none());
        assert!(pay_to_target(b"not a valid handle!!").is_none());
    }

    #[test]
    fn load_node_wallet_seed_reads_created_wallet_and_rejects_corrupt_header() {
        let dir = temp_test_dir("wallet_seed");
        assert_eq!(load_node_wallet_seed(&dir).unwrap(), None);

        let created_pk =
            load_or_create_node_wallet_pubkey(&dir, NetworkProfile::LocalDevnet).unwrap();
        let seed = load_node_wallet_seed(&dir)
            .unwrap()
            .expect("node.wallet seed exists");
        let net_seed = xcr_secrets::network_seed(&seed, NetworkProfile::LocalDevnet);
        let derived_pk = xcr_contracts::keys::account_keypair(&net_seed).public_key();
        assert_eq!(derived_pk, created_pk);

        fs::write(dir.join(NODE_WALLET_FILE), b"BADHEAD123").unwrap();
        assert!(load_node_wallet_seed(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_reward_policy_blocks_guest_hijack_and_stale_revisions_while_allowing_owner_updates() {
        let dir = temp_test_dir("policy_guard");
        let owner_seed = [0x11; 32];
        let guest_seed = [0x22; 32];

        assert!(load_reward_policy_from_dir(&dir).unwrap().is_none());
        assert!(SignedRewardPolicy::sign(&owner_seed, 1, Vec::new()).is_err());

        let policy_v1 = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![RewardTargetSpec::handle("@Alice.xcr", 1).unwrap()],
        )
        .unwrap();
        assert!(policy_v1.verify());

        save_reward_policy_to_dir(&dir, &policy_v1).unwrap();
        assert!(xcr_secrets::is_owner_only(&dir.join(PAY_TO_POLICY_FILE)));

        let loaded = load_reward_policy_from_dir(&dir)
            .unwrap()
            .expect("loaded v1 policy");
        assert_eq!(loaded, policy_v1);

        // Guest attempting to overwrite with a higher revision is refused (`PermissionDenied`).
        let guest_hijack = SignedRewardPolicy::sign(
            &guest_seed,
            99,
            vec![RewardTargetSpec::handle("@mallory.xcr", 1).unwrap()],
        )
        .unwrap();
        assert!(guest_hijack.verify());
        let err = save_reward_policy_to_dir(&dir, &guest_hijack).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Same owner attempting replay (`revision == 1`) or rollback (`revision == 0`) is refused.
        for stale_rev in [0u64, 1u64] {
            let stale = SignedRewardPolicy::sign(
                &owner_seed,
                stale_rev,
                vec![RewardTargetSpec::handle("@bob.xcr", 1).unwrap()],
            )
            .unwrap();
            let err = save_reward_policy_to_dir(&dir, &stale).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }

        // Tampered signature is rejected before touching disk.
        let mut tampered = SignedRewardPolicy::sign(
            &owner_seed,
            2,
            vec![RewardTargetSpec::handle("@bob.xcr", 1).unwrap()],
        )
        .unwrap();
        tampered.signature_bytes[10] ^= 0xff;
        assert!(!tampered.verify());
        assert!(save_reward_policy_to_dir(&dir, &tampered).is_err());

        // Legitimate owner update (`revision == 2`) succeeds and persists atomically.
        let policy_v2 = SignedRewardPolicy::sign(
            &owner_seed,
            2,
            vec![
                RewardTargetSpec::handle("@alice.xcr", 1).unwrap(),
                RewardTargetSpec::handle("@bob.xcr", 1).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &policy_v2).unwrap();
        let reloaded = load_reward_policy_from_dir(&dir).unwrap().unwrap();
        assert_eq!(reloaded, policy_v2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_epoch_reward_pubkey_handles_ledger_names_key_rotation_and_weighted_50_50_splits() {
        let dir = temp_test_dir("resolve");
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();

        let fallback_pk = xcr_contracts::keys::account_keypair(&[0x01; 32]).public_key();
        let owner_seed = [0x10; 32];
        let owner_pk = xcr_contracts::keys::account_keypair(&owner_seed).public_key();
        let alice_pk = xcr_contracts::keys::account_keypair(&[0x20; 32]).public_key();
        let alice_rotated_pk = xcr_contracts::keys::account_keypair(&[0x21; 32]).public_key();
        let bob_pk = xcr_contracts::keys::account_keypair(&[0x30; 32]).public_key();

        // 1. Default fallback when neither `pay_to.policy` nor `pay_to.pub` exists.
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            fallback_pk
        );

        // 2. `pay_to.pub` with `@alice.xcr` falls back to `fallback_pk` before handle registration,
        // then resolves to Alice's ledger account key (and follows key rotation!).
        xcr_secrets::write_owner_only_file(
            &dir.join(PAY_TO_FILE),
            &pay_to_handle_bytes("@alice.xcr").unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            fallback_pk
        );

        let alice_addr = alice_pk.to_address();
        ledger
            .append(WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertHandle {
                tx_id: Hash32([0xaa; 32]),
                handle: StoredOnchainHandle {
                    name: "alice".to_owned(),
                    owner: alice_addr,
                    owner_pubkey: alice_pk,
                    stealth_uri: "address/private:alice".to_owned(),
                    owner_since_epoch: 0,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_pk
        );

        // Simulate rotated spend key on Alice's account in the ledger (`C-C07`):
        // `resolve_epoch_reward_pubkey` MUST keep Alice's canonical genesis `alice_pk` (whose
        // `to_address() == alice_addr`) so `seal_apply_plan::reward_upserts` credits `alice_addr`
        // (preserving `alice_rotated_pk` as active spend key) instead of an orphan address!
        ledger
            .append(WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_rotated_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_pk
        );

        // Direct `Pubkey(alice_pk)` in `pay_to.pub` also keeps Alice's canonical genesis key.
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_FILE), &pay_to_bytes(&alice_pk))
            .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_pk
        );

        // 3. `SignedRewardPolicy` overrides `pay_to.pub` and alternates 50/50 `[50, 50]` cleanly
        // every epoch (`0, 1, 2, 3`), falling back to `policy.owner_pubkey` while `@bob.xcr` is
        // not yet settled and switching to `bob_pk` as soon as `@bob.xcr` is registered.
        let split_policy = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![
                RewardTargetSpec::handle("@alice.xcr", 50).unwrap(),
                RewardTargetSpec::handle("@bob.xcr", 50).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &split_policy).unwrap();

        // `@bob.xcr` unsettled -> odd epochs fall back to `owner_pk`.
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_pk
        );
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(1), &ledger, &fallback_pk),
            owner_pk
        );

        // Register `@bob.xcr` in the ledger -> odd epochs immediately pay `bob_pk`.
        let bob_addr = bob_pk.to_address();
        ledger
            .append(WalRecord::UpsertAccount {
                address: bob_addr,
                public_key: bob_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertHandle {
                tx_id: Hash32([0xbb; 32]),
                handle: StoredOnchainHandle {
                    name: "bob".to_owned(),
                    owner: bob_addr,
                    owner_pubkey: bob_pk,
                    stealth_uri: "address/private:bob".to_owned(),
                    owner_since_epoch: 1,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        for ep in 0..8u64 {
            let expected = if ep % 2 == 0 { alice_pk } else { bob_pk };
            assert_eq!(
                resolve_epoch_reward_pubkey(&dir, EpochId(ep), &ledger, &fallback_pk),
                expected,
                "50/50 split must alternate at epoch {ep}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_node_state_hot_reloads_reward_policy_and_absorbs_resolved_seeds() {
        let dir = temp_test_dir("hot_reload");
        let cfg = MeshPeerConfig {
            network: NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            // Non-empty initial seed puts the node in `awaiting_initial_sync = true` so no Epoch-0
            // share is committed before we test live hot-reload.
            seed_peers: vec!["127.0.0.1:19501".parse().unwrap()],
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        };
        let mut node = build_mesh_node_state(cfg, None).unwrap();
        assert_eq!(
            node.identity.local_reward_pk,
            node.identity.fallback_node_pubkey
        );

        // Hot-write `pay_to.pub` while node is live -> `refresh_reward_pubkey` switches live!
        let wallet_pk = xcr_contracts::keys::account_keypair(&[0x55; 32]).public_key();
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_FILE), &pay_to_bytes(&wallet_pk))
            .unwrap();
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.identity.local_reward_pk, wallet_pk);

        // Hot-write a 50/50 `SignedRewardPolicy` -> switches live and rotates across epochs!
        let owner_seed = [0x66; 32];
        let alice_pk = xcr_contracts::keys::account_keypair(&[0x77; 32]).public_key();
        let bob_pk = xcr_contracts::keys::account_keypair(&[0x88; 32]).public_key();
        let policy = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![
                RewardTargetSpec::pubkey(alice_pk, 1).unwrap(),
                RewardTargetSpec::pubkey(bob_pk, 1).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &policy).unwrap();

        node.consensus.active_epoch = EpochId(0);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.identity.local_reward_pk, alice_pk);

        node.consensus.active_epoch = EpochId(1);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.identity.local_reward_pk, bob_pk);

        node.consensus.active_epoch = EpochId(2);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.identity.local_reward_pk, alice_pk);

        // C-1 / S4-12: Background peer discovery stores discovered endpoints directly in
        // `eclipse_pool` and `known_targets` without ever promoting untrusted DHT/LAN peers into
        // `cfg.seed_peers`.
        let new_seed: SocketAddr = "127.0.0.1:19502".parse().unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(vec![new_seed, node.peers.actual_bind]).unwrap();
        node.peers.peer_discovery_rx = Some(rx);
        node.peers.last_peer_discovery_refresh = Some(Instant::now());
        node.poll_peer_discovery_refresh();
        assert!(!node.config.cfg.seed_peers.contains(&new_seed));
        assert!(node.peers.eclipse_pool.contains(&new_seed));
        assert!(node.peers.known_targets.contains(&new_seed));
        assert!(!node.config.cfg.seed_peers.contains(&node.peers.actual_bind));

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_replaced_reward_policy_fails_closed_without_downgrading_to_pay_to_pub() {
        let dir = temp_test_dir("policy_fail_closed");
        let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let fallback_pk = xcr_contracts::keys::account_keypair(&[0x01; 32]).public_key();
        let pub_target = xcr_contracts::keys::account_keypair(&[0x02; 32]).public_key();
        let alice_pk = xcr_contracts::keys::account_keypair(&[0x21; 32]).public_key();
        let mallory_pk = xcr_contracts::keys::account_keypair(&[0x99; 32]).public_key();

        // Install a valid `pay_to.pub` AND a valid `pay_to.policy` v2.
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_FILE), &pay_to_bytes(&pub_target))
            .unwrap();
        let owner_seed = [0x44; 32];
        let v2 = SignedRewardPolicy::sign(
            &owner_seed,
            2,
            vec![RewardTargetSpec::pubkey(alice_pk, 1).unwrap()],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &v2).unwrap();

        let mut pinned = None;
        let resolved = resolve_epoch_reward_pubkey_pinned(
            &dir,
            EpochId(0),
            &ledger,
            &fallback_pk,
            &mut pinned,
        )
        .unwrap();
        assert_eq!(resolved, alice_pk);
        assert_eq!(pinned, Some((v2.owner_pubkey, 2)));

        // Corrupting `pay_to.policy` blocks `save_reward_policy_to_dir` AND fails closed on reload
        // (must NEVER fall back to `pay_to.pub` or allow guest overwrite!).
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_POLICY_FILE), b"corrupt-policy")
            .unwrap();
        let guest_policy = SignedRewardPolicy::sign(
            &[0x99; 32],
            99,
            vec![RewardTargetSpec::pubkey(mallory_pk, 1).unwrap()],
        )
        .unwrap();
        assert!(
            save_reward_policy_to_dir(&dir, &guest_policy).is_err(),
            "corrupt pay_to.policy must fail closed and refuse overwrite"
        );
        assert!(
            resolve_epoch_reward_pubkey_pinned(
                &dir,
                EpochId(1),
                &ledger,
                &fallback_pk,
                &mut pinned
            )
            .is_err(),
            "corrupt pay_to.policy must fail closed instead of downgrading to pay_to.pub"
        );

        // Deleting `pay_to.policy` while pinned also fails closed.
        fs::remove_file(dir.join(PAY_TO_POLICY_FILE)).unwrap();
        assert!(
            resolve_epoch_reward_pubkey_pinned(
                &dir,
                EpochId(2),
                &ledger,
                &fallback_pk,
                &mut pinned
            )
            .is_err(),
            "deleting pinned pay_to.policy must refuse unauthenticated downgrade"
        );

        // Rolling back to revision 1 fails closed against pinned revision 2.
        let v1 = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![RewardTargetSpec::pubkey(mallory_pk, 1).unwrap()],
        )
        .unwrap();
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_POLICY_FILE), &v1.to_bytes()).unwrap();
        assert!(
            resolve_epoch_reward_pubkey_pinned(
                &dir,
                EpochId(3),
                &ledger,
                &fallback_pk,
                &mut pinned
            )
            .is_err(),
            "revision rollback below pinned revision must fail closed"
        );

        // Switching owner while pinned fails closed.
        xcr_secrets::write_owner_only_file(&dir.join(PAY_TO_POLICY_FILE), &guest_policy.to_bytes())
            .unwrap();
        assert!(
            resolve_epoch_reward_pubkey_pinned(
                &dir,
                EpochId(4),
                &ledger,
                &fallback_pk,
                &mut pinned
            )
            .is_err(),
            "owner switch against pinned policy must fail closed"
        );

        drop(ledger);
        let _ = fs::remove_dir_all(&dir);
    }
}
