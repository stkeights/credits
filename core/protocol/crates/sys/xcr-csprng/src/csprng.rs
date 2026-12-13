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

//! Operating-system cryptographically secure random number generator (`BCryptGenRandom` on
//! Windows, `getrandom(2)` on Linux/Android/FreeBSD/DragonFly/illumos/Solaris, `getentropy(2)` on
//! macOS/OpenBSD/NetBSD, and `/dev/urandom` on other Unix targets) with zero fallback.

use std::io;

/// Fills `buf` with bytes from the operating system's CSPRNG.
pub fn fill_bytes(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    imp::fill(buf)
}

/// Returns 32 bytes from the operating system's CSPRNG.
pub fn random_32() -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    fill_bytes(&mut out)?;
    Ok(out)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is a valid, writable, exclusively borrowed buffer of exactly
            // `chunk.len()` bytes (bounded by `u32::MAX` above); a null algorithm handle is
            // required when passing `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(io::Error::other(format!(
                    "BCryptGenRandom failed with NTSTATUS {status:#010x}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "solaris"
))]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    unsafe extern "C" {
        fn getrandom(
            buf: *mut core::ffi::c_void,
            buflen: usize,
            flags: core::ffi::c_uint,
        ) -> isize;
    }

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let rem = &mut buf[offset..];
            // SAFETY: `rem` is a valid, writable, exclusively borrowed slice of `rem.len()` bytes;
            // `flags == 0` requests the kernel urandom CSPRNG (waiting if unseeded at early boot).
            let n = unsafe { getrandom(rem.as_mut_ptr().cast(), rem.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let written = n as usize;
            if written == 0 || written > rem.len() {
                return Err(io::Error::other(format!(
                    "getrandom returned invalid length {written} for {} requested bytes",
                    rem.len()
                )));
            }
            offset += written;
        }
        Ok(())
    }
}

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd"))]
#[allow(unsafe_code)]
mod imp {
    use std::io;

    unsafe extern "C" {
        fn getentropy(buf: *mut core::ffi::c_void, buflen: usize) -> core::ffi::c_int;
    }

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        for chunk in buf.chunks_mut(256) {
            // SAFETY: `chunk` is a valid, writable, exclusively borrowed slice of at most 256 bytes,
            // which is the POSIX/BSD/macOS maximum accepted by `getentropy(2)`.
            let rc = unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "macos",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
mod imp {
    use std::fs::File;
    use std::io::{self, Read};

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        let mut file = File::open("/dev/urandom")?;
        file.read_exact(buf)
    }
}

#[cfg(not(any(windows, unix)))]
compile_error!("xcr-csprng: no operating-system CSPRNG is wired up for this target");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_distinct_non_zero_outputs() {
        let a = random_32().expect("os rng");
        let b = random_32().expect("os rng");
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn fills_large_and_empty_buffers() {
        let mut empty: [u8; 0] = [];
        fill_bytes(&mut empty).expect("empty fill");
        let mut big = vec![0u8; 1 << 16];
        fill_bytes(&mut big).expect("large fill");
        // A 64 KiB all-zero output from a working CSPRNG has probability ~2^-524288.
        assert!(big.iter().any(|&b| b != 0));
    }

    #[test]
    fn concurrent_high_frequency_fills_succeed_without_fd_exhaustion() {
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..256 {
                        let r = random_32().expect("concurrent os rng");
                        assert_ne!(r, [0u8; 32]);
                    }
                });
            }
        });
    }
}
