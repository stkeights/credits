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

#![warn(clippy::undocumented_unsafe_blocks)]

//! Local secrets of a Credits node or wallet (`xcr-secrets`).
//!
//! - [`wipe`]: overwriting secrets in memory with volatile writes the compiler cannot remove.
//! - [`zeroizing_seed`]: a 32-byte secret wiped from memory on drop.
//! - [`zeroizing`]: canonical drop-zeroizing wrappers ([`ZeroizingBytes`], [`ZeroizingString`],
//!   [`SecretInputBuf`]) with redacted `Debug` output and unbuffered secret line reading.
//! - [`passphrase`]: a wallet passphrase wiped from memory on drop.
//! - [`seed_version`]: making a master seed, and telling a current one from a guessable old one.
//! - [`mod@network_seed`]: the seed used on one network, derived from the master seed.
//! - [`admin_cookie`]: the token that lets the local operator control a running node.
//! - [`key_file`]: the versioned headers of key files, and how older ones are migrated and newer
//!   ones refused.
//! - [`keystore_v6`]: pre-KDF DoS-bounded untrusted `XCRENC05` / `XCRENC06` keystore validation
//!   and opening enforcing [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] and [`MAX_KEYSTORE_SLOTS`].
//! - [`owner_only`]: files and folders only the current OS user can open, on Unix and Windows.
//! - [`segmented_store`]: crash-safe, owner-only, rolling-segment append log (`O(1)` appends,
//!   4 MiB segments, torn-tail recovery, non-overlapping generation-manifest compaction, optional
//!   per-record ChaCha20-Poly1305 AEAD).
//! - [`kdf_policy`]: 1,000-year Argon2id keystore work-factor ceilings, untrusted dual-slot caps,
//!   and presets.
//!
//! Both the node and the wallet SDK need these, so they live below both.

pub mod admin_cookie;
pub mod kdf_policy;
pub mod key_file;
pub mod keystore_v6;
pub mod network_seed;
pub mod owner_only;
pub mod passphrase;
pub mod seed_version;
pub mod segmented_store;
pub mod wipe;
pub mod zeroizing;
pub mod zeroizing_seed;

pub use admin_cookie::{
    ADMIN_COOKIE_ENV, ADMIN_COOKIE_FILE, AdminCookieGuard, BOUND_PORT_FILE,
    create_fresh_admin_token, load_or_create_admin_token, read_admin_token,
    read_admin_token_zeroizing, register_local_admin_token, resolve_admin_token_for_node,
    resolve_admin_token_zeroizing, rotate_admin_token, set_explicit_admin_cookie_path,
    unregister_local_admin_token,
};
pub use kdf_policy::{
    KdfPolicyError, KdfPreset, MAX_KDF_ITERATIONS, MAX_KDF_LANES, MAX_KDF_MEMORY_KIB,
    MAX_KDF_WORK_FACTOR, MAX_KDF_WORK_FACTOR_MIB_PASSES, MAX_KEYSTORE_SLOTS,
    UNTRUSTED_MAX_KDF_ITERATIONS, UNTRUSTED_MAX_KDF_LANES, UNTRUSTED_MAX_KDF_MEMORY_KIB,
    UNTRUSTED_MAX_KDF_WORK_FACTOR, kdf_total_work_factor_kib_passes, kdf_work_factor_kib_passes,
    validate_kdf_params, validate_kdf_params_for_slots, validate_kdf_params_with_caps,
    validate_untrusted_kdf_params,
};
pub use keystore_v6::{
    ValidatedKeystoreHeader, derive_untrusted_keystore_key, open_untrusted_keystore_v6,
    open_untrusted_wallet_bytes, parse_keystore_header_with_slot_and_work_cap,
    parse_untrusted_keystore_header,
};
pub use network_seed::{NETWORK_SEED_TAG, network_seed};
pub use owner_only::{
    DEFAULT_MAX_OWNER_ONLY_FILE_BYTES, create_new_owner_only_file, create_owner_only_dir,
    ensure_owner_only_dir, is_owner_only, linux_o_nofollow_for_arch, open_or_create_lock_file,
    read_owner_only_file, read_owner_only_file_capped, replace_file_write_through_preserving_acl,
    write_owner_only_file,
};
#[cfg(unix)]
pub use owner_only::{unix_o_nofollow, unix_o_nonblock};
pub use passphrase::ZeroizingPassphrase;
pub use seed_version::{MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, is_current_seed, new_master_seed};
pub use segmented_store::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_SEGMENTED_STORE_DOMAIN, EncryptedSegmentedLog,
    HARD_MAX_SEGMENT_BYTES, MIN_SEGMENT_BYTES, SEGMENT_HEADER_MAGIC, SEGMENT_INDEX_MAGIC,
    SegmentMeta, SegmentedOwnerOnlyStore, SegmentedRecord, SegmentedRecordIter,
    SegmentedStoreConfig,
};
pub use wipe::{
    Zeroize, Zeroizing, wipe_bytes, wipe_slice, wipe_string, wipe_vec, zeroize_bytes,
    zeroize_slice, zeroize_vec,
};
pub use zeroizing::{
    DEFAULT_SECRET_LINE_CAPACITY, MAX_SECRET_LINE_BYTES, SecretInputBuf, ZeroizingBytes,
    ZeroizingString, read_line_unbuffered,
};
pub use zeroizing_seed::ZeroizingSeed;

mod release_probe;

pub use release_probe::release_probe;
