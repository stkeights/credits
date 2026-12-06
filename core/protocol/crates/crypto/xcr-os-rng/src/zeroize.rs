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

//! Canonical volatile memory zeroization primitives (`zeroize_bytes`, `zeroize_slice`,
//! `zeroize_vec`), shared across cryptographic and secret-handling crates so secret material is
//! never eliminated by dead-store optimisation.

use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrites every byte of `buf` with zero using volatile writes, then a `SeqCst` compiler
/// fence, so the wipe cannot be optimised away or moved after the memory is freed or reused.
#[allow(unsafe_code)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from a `&mut [u8]`, so it is non-null, aligned, initialised and
        // exclusively borrowed for the duration of the write.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// [`zeroize_bytes`] for a slice of any plain value type (words of a hash state, polynomial
/// coefficients, memory blocks): each element is overwritten with `T::default()` (zero for the
/// integer types) by a volatile write, then a `SeqCst` compiler fence.
#[allow(unsafe_code)]
pub fn zeroize_slice<T: Copy + Default>(buf: &mut [T]) {
    for item in buf.iter_mut() {
        // SAFETY: `item` comes from a `&mut [T]`, so it is non-null, aligned, initialised and
        // exclusively borrowed; `T: Copy` means no destructor is skipped by overwriting it.
        unsafe { core::ptr::write_volatile(item, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipes the whole allocation of `bytes`, including any spare capacity beyond its length
/// (where earlier, longer contents may remain), then empties it. The allocation is kept.
pub fn zeroize_vec(bytes: &mut Vec<u8>) {
    // Filling up to the capacity never reallocates.
    bytes.resize(bytes.capacity(), 0);
    zeroize_bytes(bytes);
    bytes.clear();
}

/// Compatibility alias for [`zeroize_bytes`].
#[inline]
pub fn wipe_bytes(buf: &mut [u8]) {
    zeroize_bytes(buf);
}

/// Compatibility alias for [`zeroize_slice`].
#[inline]
pub fn wipe_slice<T: Copy + Default>(buf: &mut [T]) {
    zeroize_slice(buf);
}

/// Compatibility alias for [`zeroize_vec`].
#[inline]
pub fn wipe_vec(bytes: &mut Vec<u8>) {
    zeroize_vec(bytes);
}

#[cfg(test)]
#[allow(unsafe_code)]
mod wipe_tests {
    use super::*;

    #[test]
    fn wipes_every_byte_and_the_spare_capacity() {
        let mut a = [0xa5u8; 37];
        wipe_bytes(&mut a);
        assert_eq!(a, [0; 37]);

        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0x5a; 64]);
        v.truncate(10);
        let (ptr, cap) = (v.as_ptr(), v.capacity());
        wipe_vec(&mut v);
        assert!(v.is_empty());
        assert_eq!((v.as_ptr(), v.capacity()), (ptr, cap), "same allocation");
        let spare = v.spare_capacity_mut();
        // SAFETY: `wipe_vec` initialised the whole capacity before clearing the length.
        assert!(spare.iter().all(|b| unsafe { b.assume_init() } == 0));

        let mut words = [u64::MAX; 25];
        wipe_slice(&mut words);
        assert_eq!(words, [0; 25]);
        let mut coeffs = [-7i32; 256];
        wipe_slice(&mut coeffs);
        assert!(coeffs.iter().all(|&c| c == 0));
    }
}
