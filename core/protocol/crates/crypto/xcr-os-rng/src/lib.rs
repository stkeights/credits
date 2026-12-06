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

//! Zero-dependency **operating-system CSPRNG bridge** (`xcr-os-rng`).
//!
//! Every secret in Credits (wallet seeds, node identities, Shamir entropy, HTLC
//! preimages, ephemeral keys, keystore salts, CSRF tokens) must come from the operating
//! system's cryptographically secure random number generator, never from the clock, process ID
//! or file paths, all of which an attacker can guess.
//!
//! - **Windows:** `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (the one `unsafe`
//!   FFI call in this crate's RNG path).
//! - **Linux, macOS, BSD and other Unix:** reads `/dev/urandom` with safe `std::fs` I/O.
//!
//! There is deliberately no fallback: if the OS generator fails, callers get an error instead
//! of weak entropy.
//!
//! It also holds the one primitive every crate needs to wipe a secret from memory,
//! [`wipe_bytes`]: a volatile write per byte, which the compiler must perform, then a `SeqCst`
//! compiler fence, plus [`bind_dual_stack_udp`] so `xcr-net-link` can clear `IPV6_V6ONLY`
//! without pulling third-party socket crates into the workspace.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod csprng;
mod dual_stack_udp;
mod release_probe;
pub mod zeroize;

pub use csprng::{fill_bytes, random_32};
pub use dual_stack_udp::bind_dual_stack_udp;
pub use release_probe::release_probe;
pub use zeroize::{wipe_bytes, wipe_slice, wipe_vec, zeroize_bytes, zeroize_slice, zeroize_vec};
