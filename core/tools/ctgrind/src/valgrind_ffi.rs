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

//! Safe Rust wrappers around Valgrind's `VALGRIND_MAKE_MEM_UNDEFINED` / `VALGRIND_MAKE_MEM_DEFINED`
//! client requests (`csrc/ctgrind_shim.c`), with a safe no-op fallback when built without
//! `--features valgrind`.

use core::hint::black_box;

#[cfg(feature = "valgrind")]
unsafe extern "C" {
    fn xcr_ctgrind_poison(ptr: *const core::ffi::c_void, len: usize);
    fn xcr_ctgrind_unpoison(ptr: *const core::ffi::c_void, len: usize);
    fn xcr_ctgrind_running_on_valgrind() -> u32;
}

/// Returns `true` when compiled with `--features valgrind` and currently executing under Valgrind.
#[inline]
pub fn running_on_valgrind() -> bool {
    #[cfg(feature = "valgrind")]
    {
        // SAFETY: `xcr_ctgrind_running_on_valgrind` executes Valgrind's `RUNNING_ON_VALGRIND`
        // client request macro with no pointer arguments.
        unsafe { xcr_ctgrind_running_on_valgrind() != 0 }
    }
    #[cfg(not(feature = "valgrind"))]
    {
        false
    }
}

/// Marks `bytes` as secret / undefined in Valgrind memcheck so any conditional branch or
/// secret-dependent memory address computation derived from `bytes` triggers a Valgrind error.
#[inline]
pub fn poison_slice(bytes: &[u8]) {
    black_box(bytes);
    #[cfg(feature = "valgrind")]
    {
        // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes; `VALGRIND_MAKE_MEM_UNDEFINED`
        // only updates Valgrind's shadow validity metadata and does not mutate program memory.
        unsafe {
            xcr_ctgrind_poison(bytes.as_ptr().cast(), bytes.len());
        }
    }
}

/// Marks `bytes` as public / defined in Valgrind memcheck (e.g., public keys, ciphertexts,
/// signatures, or final verification verdicts after constant-time execution finishes).
#[inline]
pub fn unpoison_slice(bytes: &[u8]) {
    #[cfg(feature = "valgrind")]
    {
        // SAFETY: `bytes.as_ptr()` is valid for `bytes.len()` bytes; `VALGRIND_MAKE_MEM_DEFINED`
        // only updates Valgrind's shadow validity metadata and does not mutate program memory.
        unsafe {
            xcr_ctgrind_unpoison(bytes.as_ptr().cast(), bytes.len());
        }
    }
    black_box(bytes);
}

/// Marks a `bool` verdict as defined so the harness can assert correctness after the timed
/// constant-time boundary completes.
#[inline]
pub fn unpoison_bool(val: bool) -> bool {
    let mut b = u8::from(val);
    unpoison_slice(core::slice::from_mut(&mut b));
    b != 0
}
