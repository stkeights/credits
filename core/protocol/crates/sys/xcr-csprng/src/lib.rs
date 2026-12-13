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

//! Zero-dependency **operating-system CSPRNG and volatile memory wipe** (`xcr-csprng`).
//!
//! Every secret in Credits (wallet seeds, node identities, Shamir entropy, HTLC
//! preimages, ephemeral keys, keystore salts, CSRF tokens) must come from the operating
//! system's cryptographically secure random number generator, never from the clock, process ID
//! or file paths, all of which an attacker can guess.
//!
//! - **Windows:** `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
//! - **Linux, Android, FreeBSD, DragonFly, illumos, Solaris:** `getrandom(2)` (blocking only until
//!   the kernel CSPRNG is initialized; no cached file descriptor).
//! - **macOS, OpenBSD, NetBSD:** `getentropy(2)` in 256-byte chunks.
//! - **Other Unix:** reads `/dev/urandom` per call via `std::fs` without caching a file descriptor.
//!
//! There is deliberately no fallback: if the OS generator fails, callers get an error instead
//! of weak entropy.
//!
//! It also holds the one primitive every crate needs to wipe a secret from memory,
//! [`wipe_bytes`]: a volatile write per byte, which the compiler must perform, then a `SeqCst`
//! compiler fence. This repository contains zero network socket code.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod csprng;
mod release_probe;
pub mod zeroize;

pub use csprng::{fill_bytes, random_32};
pub use release_probe::{OS_RNG_CONTRACT, release_probe};
pub use zeroize::{wipe_bytes, wipe_slice, wipe_vec, zeroize_bytes, zeroize_slice, zeroize_vec};
