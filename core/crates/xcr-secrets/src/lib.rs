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

//! Local secrets of a Credits node or wallet (`xcr-secrets`).
//!
//! - [`wipe`]: overwriting secrets in memory with volatile writes the compiler cannot remove.
//! - [`zeroizing_seed`]: a 32-byte secret wiped from memory on drop.
//! - [`passphrase`]: a wallet passphrase wiped from memory on drop.
//! - [`seed_version`]: making a master seed, and telling a current one from a guessable old one.
//! - [`network_seed`]: the seed used on one network, derived from the master seed.
//! - [`admin_cookie`]: the token that lets the local operator control a running node.
//! - [`key_file`]: the versioned headers of key files, and how older ones are migrated and newer
//!   ones refused.
//! - [`owner_only`]: files and folders only the current OS user can open, on Unix and Windows.
//! - [`segmented_store`]: crash-safe, owner-only, rolling-segment append log (`O(1)` appends,
//!   4 MiB segments, torn-tail recovery, optional per-record ChaCha20-Poly1305 AEAD).
//! - [`kdf_policy`]: 1,000-year Argon2id keystore work-factor ceilings and presets.
//!
//! Both the node and the wallet SDK need these, so they live below both.

pub mod admin_cookie;
pub mod kdf_policy;
pub mod key_file;
pub mod network_seed;
pub mod owner_only;
pub mod passphrase;
pub mod seed_version;
pub mod segmented_store;
pub mod wipe;
pub mod zeroizing_seed;

pub use admin_cookie::{
    ADMIN_COOKIE_ENV, ADMIN_COOKIE_FILE, BOUND_PORT_FILE, load_or_create_admin_token,
    read_admin_token, register_local_admin_token, resolve_admin_token_for_node,
    set_explicit_admin_cookie_path,
};
pub use kdf_policy::{
    KdfPolicyError, KdfPreset, MAX_KDF_ITERATIONS, MAX_KDF_LANES, MAX_KDF_MEMORY_KIB,
    MAX_KDF_WORK_FACTOR, MAX_KDF_WORK_FACTOR_MIB_PASSES, UNTRUSTED_MAX_KDF_WORK_FACTOR,
    kdf_work_factor_kib_passes, validate_kdf_params, validate_kdf_params_with_caps,
};
pub use network_seed::{NETWORK_SEED_TAG, network_seed};
pub use owner_only::{
    DEFAULT_MAX_OWNER_ONLY_FILE_BYTES, create_new_owner_only_file, create_owner_only_dir,
    ensure_owner_only_dir, is_owner_only, open_or_create_lock_file, read_owner_only_file,
    read_owner_only_file_capped, write_owner_only_file,
};
pub use passphrase::ZeroizingPassphrase;
pub use seed_version::{MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, is_current_seed, new_master_seed};
pub use segmented_store::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_SEGMENTED_STORE_DOMAIN, EncryptedSegmentedLog,
    HARD_MAX_SEGMENT_BYTES, MIN_SEGMENT_BYTES, SEGMENT_HEADER_MAGIC, SEGMENT_INDEX_MAGIC,
    SegmentMeta, SegmentedOwnerOnlyStore, SegmentedRecord, SegmentedRecordIter,
    SegmentedStoreConfig,
};
pub use wipe::{wipe_bytes, wipe_slice, wipe_vec, zeroize_bytes, zeroize_slice, zeroize_vec};
pub use zeroizing_seed::ZeroizingSeed;

mod release_probe;

pub use release_probe::release_probe;
