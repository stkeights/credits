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

//! Zero-Dependency **Headless Linux GPU Compute Bridge (`xcr-gpu-sys`)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local headless OpenCL compute bridge and worker-process plumbing; safe to
//!   optimize locally provided the SHA-256 folding kernel keeps `[CONSENSUS-FROZEN]` bit-for-bit parity with `xcr_ponc::execute_zk_fold_from_context`.
//!
//! - **Zero external `crates.io` dependencies.**
//! - **Strict `unsafe` boundary:** Encapsulates dynamic runtime loading (`dlopen` / `dlsym` of
//!   `libOpenCL.so.1` across NVIDIA CUDA, AMD ROCm, and Intel headless Linux servers) inside this
//!   single platform crate, exposing a 100% safe Rust `HeadlessLinuxGpu` API to `xcr-node` / `xcr-console`.
//! - **Zero X11 / Wayland / OpenGL requirement:** Talks directly to headless Linux compute ICDs.
//! - **Zero link-time GPU requirement:** CPU-only Linux droplets without `libOpenCL.so.1` return
//!   `HeadlessLinuxGpu::probe() == None` in `< 0.1 ms` and run pure CPU `PoNC` cleanly.
//! - **Out of the node's process:** `xcr-console` never calls [`HeadlessLinuxGpu`] itself. It runs
//!   it in a separate `xcr-console gpu-worker` process ([`worker`]), so a fault in a vendor OpenCL
//!   compiler or driver can crash only that worker, which holds no keys or node state.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod worker;

mod release_probe;

pub use release_probe::release_probe;

/// Sanitizes an untrusted OpenCL vendor device-name string by replacing ASCII/Unicode control
/// characters with spaces, collapsing whitespace, and trimming, so vendor strings containing
/// `\t`/`\r`/`\x1b` never cause [`worker::WorkerMessage::decode`] to reject a valid GPU (`14 L-02`).
pub(crate) fn sanitize_device_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(worker::MAX_DEVICE_NAME_BYTES));
    let mut prev_space = false;
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        "OpenCL GPU".to_owned()
    } else {
        out
    }
}

/// OpenCL C99 8-round RFC 6234 SHA-256 `RecursiveZkState` folding kernel (bit-identical to
/// `xcr_ponc::execute_zk_fold_from_context` and the `wgpu` WGSL desktop shader).
pub const OPENCL_ZK_FOLD_KERNEL_SRC: &str = r#"
__constant uint K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint rotr32(uint x, uint n) {
    return (x >> n) | (x << (32u - n));
}

inline void sha256_block(uint w[16], uint h_out[8]) {
    uint schedule[64];
    for (int i = 0; i < 16; ++i) {
        schedule[i] = w[i];
    }
    for (int i = 16; i < 64; ++i) {
        uint s0 = rotr32(schedule[i - 15], 7u) ^ rotr32(schedule[i - 15], 18u) ^ (schedule[i - 15] >> 3u);
        uint s1 = rotr32(schedule[i - 2], 17u) ^ rotr32(schedule[i - 2], 19u) ^ (schedule[i - 2] >> 10u);
        schedule[i] = schedule[i - 16] + s0 + schedule[i - 7] + s1;
    }

    uint a = 0x6a09e667u;
    uint b = 0xbb67ae85u;
    uint c = 0x3c6ef372u;
    uint d = 0xa54ff53au;
    uint e = 0x510e527fu;
    uint f = 0x9b05688cu;
    uint g = 0x1f83d9abu;
    uint h = 0x5be0cd19u;

    for (int i = 0; i < 64; ++i) {
        uint S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint ch = (e & f) ^ ((~e) & g);
        uint temp1 = h + S1 + ch + K256[i] + schedule[i];
        uint S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    h_out[0] = 0x6a09e667u + a;
    h_out[1] = 0xbb67ae85u + b;
    h_out[2] = 0x3c6ef372u + c;
    h_out[3] = 0xa54ff53au + d;
    h_out[4] = 0x510e527fu + e;
    h_out[5] = 0x9b05688cu + f;
    h_out[6] = 0x1f83d9abu + g;
    h_out[7] = 0x5be0cd19u + h;
}

__kernel void zk_fold_search(__global const uint* params, __global volatile uint* out_best) {
    uint gid = (uint)get_global_id(0);
    if (gid >= params[11]) {
        return;
    }
    ulong base_nonce = ((ulong)params[9] << 32) | (ulong)params[8];
    uint min_zeros = params[10];
    ulong nonce = base_nonce + (ulong)gid;

    uint w[16];
    for (int i = 0; i < 8; ++i) {
        w[i] = params[i];
    }
    w[8] = (uint)(nonce >> 32);
    w[9] = (uint)(nonce & 0xffffffffUL);
    w[10] = 0x80000000u;
    w[11] = 0u;
    w[12] = 0u;
    w[13] = 0u;
    w[14] = 0u;
    w[15] = 320u;

    uint st[8];
    sha256_block(w, st);

    for (uint r = 1u; r < 8u; ++r) {
        for (int i = 0; i < 8; ++i) {
            w[i] = st[i];
        }
        w[8] = r;
        w[9] = 0x80000000u;
        w[10] = 0u;
        w[11] = 0u;
        w[12] = 0u;
        w[13] = 0u;
        w[14] = 0u;
        w[15] = 288u;
        sha256_block(w, st);
    }

    uint z = (st[0] != 0u) ? clz(st[0]) : (32u + clz(st[1]));
    if (z >= min_zeros) {
        uint packed = (z << 24) | (gid & 0x00ffffffu);
        atomic_max(&out_best[0], packed);
        atomic_or(&out_best[1], 1u);
    }
}
"#;

/// Maximum batch size per OpenCL launch so `gid` fits losslessly in the low 24 bits of `packed`.
pub const MAX_OPENCL_BATCH_THREADS: u32 = 0x00ff_fffe;

#[inline]
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(crate) const fn unpack_opencl_winner(base_nonce: u64, packed: u32) -> (u64, u32) {
    let zeros = packed >> 24;
    let gid = (packed & 0x00ff_ffff) as u64;
    (base_nonce.wrapping_add(gid), zeros)
}

#[inline]
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(crate) fn clamp_work_sizes(
    batch_threads: u32,
    max_work_group_size: usize,
) -> Option<(u32, usize, usize)> {
    if batch_threads == 0 {
        return None;
    }
    let clamped_threads = batch_threads.min(MAX_OPENCL_BATCH_THREADS);
    let capped_wg = max_work_group_size.clamp(1, 256);
    let local_work_size = 1usize << capped_wg.ilog2();
    let global_work_size = (clamped_threads as usize)
        .max(local_work_size)
        .div_ceil(local_work_size)
        * local_work_size;
    Some((clamped_threads, global_work_size, local_work_size))
}

/// The GPU bridge's own decisions, for the release suite. A zero batch is refused. A real
/// batch is clamped into the sizes the kernel can run. The fold kernel this binary ships is
/// the one the CPU prover matches. Whether a GPU is present is not part of the result.
pub fn component_probe() -> Result<(), String> {
    if clamp_work_sizes(0, 64).is_some() {
        return Err("a zero GPU batch was accepted".to_owned());
    }
    let Some((threads, global, local)) = clamp_work_sizes(1_000, 64) else {
        return Err("a GPU batch was refused".to_owned());
    };
    if threads == 0 || local == 0 || global < local || !global.is_multiple_of(local) {
        return Err("GPU work sizes were empty".to_owned());
    }
    if !OPENCL_ZK_FOLD_KERNEL_SRC.contains("__kernel void zk_fold_search") {
        return Err("the fold kernel is missing its entry point".to_owned());
    }
    Ok(())
}

/// Trusted absolute OpenCL ICD loader paths on Linux (`NODE-19`: never bare `libOpenCL.so.1`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const LINUX_OPENCL_SYSTEM_PATHS: &[&std::ffi::CStr] = &[
    c"/usr/lib/x86_64-linux-gnu/libOpenCL.so.1",
    c"/usr/lib/aarch64-linux-gnu/libOpenCL.so.1",
    c"/usr/lib64/libOpenCL.so.1",
    c"/usr/lib/libOpenCL.so.1",
    c"/usr/local/cuda/lib64/libOpenCL.so.1",
    c"/opt/rocm/opencl/lib/libOpenCL.so.1",
];

#[cfg(any(target_os = "linux", target_os = "windows"))]
mod imp {
    use super::{OPENCL_ZK_FOLD_KERNEL_SRC, clamp_work_sizes, unpack_opencl_winner};
    use std::ffi::{CStr, c_char, c_void};
    use std::ptr;
    use std::sync::Mutex;

    const CL_SUCCESS: i32 = 0;
    const CL_DEVICE_TYPE_GPU: u64 = 1 << 2;
    const CL_DEVICE_MAX_WORK_GROUP_SIZE: u32 = 0x1004;
    const CL_DEVICE_NAME: u32 = 0x102B;
    const CL_KERNEL_WORK_GROUP_SIZE: u32 = 0x11B0;
    const CL_MEM_READ_ONLY: u64 = 1 << 2;
    const CL_MEM_READ_WRITE: u64 = 1 << 0;

    #[cfg(target_os = "linux")]
    const RTLD_NOW: i32 = 2;

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_env = "musl"), link(name = "dl"))]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }

    /// Windows `LoadLibraryExW` flag restricting DLL search strictly to `%SystemRoot%\System32`
    /// (`NODE-19`), preventing CWD / `PATH` DLL planting attacks.
    #[cfg(target_os = "windows")]
    pub(crate) const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[cfg(target_os = "windows")]
    const OPENCL_DLL_WIDE: [u16; 11] = [
        b'O' as u16,
        b'p' as u16,
        b'e' as u16,
        b'n' as u16,
        b'C' as u16,
        b'L' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];

    #[cfg(target_os = "windows")]
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    #[cfg(target_os = "windows")]
    const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
    #[cfg(target_os = "windows")]
    const GENERIC_WRITE: u32 = 0x4000_0000;
    #[cfg(target_os = "windows")]
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
    #[cfg(target_os = "windows")]
    const OPEN_EXISTING: u32 = 3;
    #[cfg(target_os = "windows")]
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    #[cfg(target_os = "windows")]
    const NUL_WIDE: [u16; 4] = [b'N' as u16, b'U' as u16, b'L' as u16, 0];

    #[cfg(target_os = "windows")]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn SetStdHandle(n_std_handle: u32, h_handle: *mut c_void) -> i32;
        fn DuplicateHandle(
            h_source_process_handle: *mut c_void,
            h_source_handle: *mut c_void,
            h_target_process_handle: *mut c_void,
            lp_target_handle: *mut *mut c_void,
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_options: u32,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[cfg(target_os = "windows")]
    unsafe extern "C" {
        fn fflush(stream: *mut c_void) -> i32;
        fn _open_osfhandle(osfhandle: isize, flags: i32) -> i32;
        fn _dup2(fd1: i32, fd2: i32) -> i32;
        fn _close(fd: i32) -> i32;
    }

    #[cfg(target_os = "windows")]
    pub(crate) unsafe fn load_system32_dll(wide_nul_name: &[u16]) -> *mut c_void {
        if wide_nul_name.last() != Some(&0) {
            return ptr::null_mut();
        }
        // SAFETY: `wide_nul_name` is checked above to be NUL-terminated UTF-16 and
        // `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts lookup strictly to `%SystemRoot%\System32`.
        unsafe {
            LoadLibraryExW(
                wide_nul_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
    }

    #[cfg(all(test, target_os = "windows"))]
    pub(crate) unsafe fn close_dll(lib: *mut c_void) {
        if !lib.is_null() {
            // SAFETY: Caller guarantees `lib` is a valid module handle returned by
            // `load_system32_dll` that has not yet been freed.
            let _ = unsafe { FreeLibrary(lib) };
        }
    }

    unsafe fn open_opencl_library() -> *mut c_void {
        #[cfg(target_os = "linux")]
        {
            for c in super::LINUX_OPENCL_SYSTEM_PATHS {
                if c.to_bytes().first() != Some(&b'/') {
                    continue;
                }
                // SAFETY: `c` is a static NUL-terminated absolute path to system `libOpenCL`.
                let lib = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
                if !lib.is_null() {
                    return lib;
                }
            }
            ptr::null_mut()
        }
        #[cfg(target_os = "windows")]
        {
            // SAFETY: `OPENCL_DLL_WIDE` is a static NUL-terminated UTF-16 DLL name.
            unsafe { load_system32_dll(&OPENCL_DLL_WIDE) }
        }
    }

    unsafe fn close_opencl_library(lib: *mut c_void) {
        if lib.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `lib` is a live handle returned by `open_opencl_library`
        // whose dependent OpenCL objects have already been released.
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = dlclose(lib);
        }
        // SAFETY: Caller guarantees `lib` is a live module handle returned by
        // `open_opencl_library` whose dependent OpenCL objects have already been released.
        #[cfg(target_os = "windows")]
        unsafe {
            let _ = FreeLibrary(lib);
        }
    }

    type FnGetPlatformIDs = unsafe extern "system" fn(u32, *mut *mut c_void, *mut u32) -> i32;
    type FnGetDeviceIDs =
        unsafe extern "system" fn(*mut c_void, u64, u32, *mut *mut c_void, *mut u32) -> i32;
    type FnGetDeviceInfo =
        unsafe extern "system" fn(*mut c_void, u32, usize, *mut c_void, *mut usize) -> i32;
    type FnCreateContext = unsafe extern "system" fn(
        *const isize,
        u32,
        *const *mut c_void,
        *const c_void,
        *mut c_void,
        *mut i32,
    ) -> *mut c_void;
    type FnCreateCommandQueue =
        unsafe extern "system" fn(*mut c_void, *mut c_void, u64, *mut i32) -> *mut c_void;
    type FnCreateProgramWithSource = unsafe extern "system" fn(
        *mut c_void,
        u32,
        *const *const c_char,
        *const usize,
        *mut i32,
    ) -> *mut c_void;
    type FnBuildProgram = unsafe extern "system" fn(
        *mut c_void,
        u32,
        *const *mut c_void,
        *const c_char,
        *const c_void,
        *mut c_void,
    ) -> i32;
    type FnCreateKernel =
        unsafe extern "system" fn(*mut c_void, *const c_char, *mut i32) -> *mut c_void;
    type FnGetKernelWorkGroupInfo = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        usize,
        *mut c_void,
        *mut usize,
    ) -> i32;
    type FnCreateBuffer =
        unsafe extern "system" fn(*mut c_void, u64, usize, *mut c_void, *mut i32) -> *mut c_void;
    type FnEnqueueWriteBuffer = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        usize,
        usize,
        *const c_void,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnEnqueueReadBuffer = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        usize,
        usize,
        *mut c_void,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnSetKernelArg = unsafe extern "system" fn(*mut c_void, u32, usize, *const c_void) -> i32;
    type FnEnqueueNDRangeKernel = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        *const usize,
        *const usize,
        *const usize,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnFinish = unsafe extern "system" fn(*mut c_void) -> i32;
    type FnReleaseHandle = unsafe extern "system" fn(*mut c_void) -> i32;

    struct OpenClSession {
        lib: *mut c_void,
        ctx: *mut c_void,
        queue: *mut c_void,
        program: *mut c_void,
        kernel: *mut c_void,
        params_buf: *mut c_void,
        out_buf: *mut c_void,
        enqueue_write: FnEnqueueWriteBuffer,
        enqueue_read: FnEnqueueReadBuffer,
        set_arg: FnSetKernelArg,
        enqueue_nd: FnEnqueueNDRangeKernel,
        finish: FnFinish,
        rel_mem: FnReleaseHandle,
        rel_kernel: FnReleaseHandle,
        rel_prog: FnReleaseHandle,
        rel_queue: FnReleaseHandle,
        rel_ctx: FnReleaseHandle,
    }

    // SAFETY: `OpenClSession` owns its OpenCL handles exclusively and is only ever accessed
    // while holding `HeadlessLinuxGpu`'s internal `Mutex<OpenClSession>`.
    unsafe impl Send for OpenClSession {}

    impl Drop for OpenClSession {
        fn drop(&mut self) {
            // SAFETY: All handles were created by `HeadlessLinuxGpu::probe()` and are released
            // once in reverse dependency order before closing the OpenCL dynamic library.
            unsafe {
                let _ = (self.rel_mem)(self.params_buf);
                let _ = (self.rel_mem)(self.out_buf);
                let _ = (self.rel_kernel)(self.kernel);
                let _ = (self.rel_prog)(self.program);
                let _ = (self.rel_queue)(self.queue);
                let _ = (self.rel_ctx)(self.ctx);
                close_opencl_library(self.lib);
            }
        }
    }

    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn getppid() -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn dup2(old_fd: i32, new_fd: i32) -> i32;
    }

    /// Lowers what the worker process may do and returns the stream it answers the node on.
    ///
    /// - `PR_SET_NO_NEW_PRIVS`: nothing the worker or a driver executes can gain privileges
    ///   (set-user-ID binaries, file capabilities).
    /// - `PR_SET_PDEATHSIG`: the kernel kills the worker if the node that started it goes away;
    ///   errors are checked and `getppid() == 1` closes the fork-to-`prctl` orphan race (`14 M-05`).
    /// - The protocol moves to a private copy of file descriptor 1, and descriptor 1 is pointed
    ///   at descriptor 2 (`/dev/null` from the node), so a driver that prints to standard output
    ///   cannot corrupt a reply.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_worker_process() -> std::io::Result<Box<dyn std::io::Write>> {
        use std::ffi::c_ulong;
        use std::os::fd::FromRawFd;
        const PR_SET_PDEATHSIG: i32 = 1;
        const PR_SET_NO_NEW_PRIVS: i32 = 38;
        const SIGKILL: c_ulong = 9;
        const F_DUPFD_CLOEXEC: i32 = 1030;
        // SAFETY: `prctl`, `getppid`, `fcntl` and `dup2` take integers only; the descriptor
        // returned by `fcntl` is new, owned by nobody else, and handed to exactly one `File`.
        unsafe {
            if prctl(
                PR_SET_NO_NEW_PRIVS,
                1 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if prctl(
                PR_SET_PDEATHSIG,
                SIGKILL,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if getppid() == 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "parent process exited before worker armed PR_SET_PDEATHSIG",
                ));
            }
            let protocol_fd = fcntl(1, F_DUPFD_CLOEXEC, 3i32);
            if protocol_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let protocol = std::fs::File::from_raw_fd(protocol_fd);
            if dup2(2, 1) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Box::new(protocol))
        }
    }

    /// Isolates the Windows worker protocol stream (`14 M-05`, `LO-07`): duplicates
    /// `STD_OUTPUT_HANDLE` into a private, non-inheritable `File` handle, redirects Win32
    /// `STD_OUTPUT_HANDLE` to `NUL`, AND redirects UCRT C runtime `fd 1` (`stdout`) to `NUL` via
    /// `_open_osfhandle` + `_dup2` so native OpenCL ICD `printf`/`puts` diagnostics can never
    /// write into the original stdout pipe and corrupt binary IPC frames.
    #[cfg(target_os = "windows")]
    pub(crate) fn prepare_worker_process() -> std::io::Result<Box<dyn std::io::Write>> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        const CRT_O_WRONLY: i32 = 0x0001;

        // Flush any buffered C runtime stdout bytes BEFORE redirecting `fd 1` and duplicating
        // the binary IPC pipe handle.
        // SAFETY: `fflush(NULL)` flushes all open C output streams cleanly.
        let _ = unsafe { fflush(ptr::null_mut()) };

        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `GetStdHandle` reads the
        // process standard output handle.
        let orig_stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if orig_stdout.is_null() || orig_stdout as isize == -1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "worker standard output handle is unavailable",
            ));
        }
        let mut protocol_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `orig_stdout` is a valid handle; `b_inherit_handle = 0` keeps the duplicated
        // protocol handle non-inheritable across any child spawned by an OpenCL compiler.
        let dup_ok = unsafe {
            let proc = GetCurrentProcess();
            DuplicateHandle(
                proc,
                orig_stdout,
                proc,
                &mut protocol_raw,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if dup_ok == 0 || protocol_raw.is_null() || protocol_raw as isize == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `DuplicateHandle` succeeded and returned a unique handle owned solely here.
        let protocol = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(protocol_raw) });

        // Open a dedicated `NUL` write handle for UCRT `fd 1` (`_open_osfhandle` takes ownership
        // of this handle) AND a separate `NUL` write handle for Win32 `SetStdHandle`.
        // SAFETY: `NUL_WIDE` is a NUL-terminated static UTF-16 string.
        let open_nul = || -> std::io::Result<*mut c_void> {
            // SAFETY: `NUL_WIDE` is a NUL-terminated static UTF-16 string and `CreateFileW`
            // accepts NULL security attributes and template handle.
            let h = unsafe {
                CreateFileW(
                    NUL_WIDE.as_ptr(),
                    GENERIC_WRITE,
                    FILE_SHARE_READ_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if h.is_null() || h as isize == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(h)
        };

        let nul_crt_handle = open_nul()?;
        // SAFETY: `nul_crt_handle` is a unique valid write handle to `NUL`. `_open_osfhandle`
        // adopts ownership of `nul_crt_handle` on success (on `-1` failure we close it ourselves).
        let nul_fd = unsafe { _open_osfhandle(nul_crt_handle as isize, CRT_O_WRONLY) };
        if nul_fd < 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `_open_osfhandle` failed, so we still uniquely own `nul_crt_handle`.
            unsafe {
                let _ = CloseHandle(nul_crt_handle);
            }
            return Err(err);
        }
        // SAFETY: `nul_fd` is a valid UCRT file descriptor pointing to `NUL`. `_dup2(nul_fd, 1)`
        // atomically closes UCRT's old `fd 1` (preventing native ICD `printf` from reaching the
        // inherited IPC pipe) and points C `fd 1` at `NUL`.
        let dup2_rc = unsafe { _dup2(nul_fd, 1) };
        let dup2_err = if dup2_rc != 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: Close the temporary `nul_fd` whether `_dup2` succeeded or failed.
        unsafe {
            let _ = _close(nul_fd);
        }
        if let Some(err) = dup2_err {
            return Err(err);
        }

        // Redirect Win32 `STD_OUTPUT_HANDLE` to `NUL` as well so direct Win32 `WriteFile`
        // callers inside vendor drivers cannot corrupt `protocol`.
        let nul_handle = open_nul()?;
        // SAFETY: `nul_handle` is a valid open write handle to `NUL`. On failure we close it;
        // on success Windows owns it as `STD_OUTPUT_HANDLE` for the lifetime of this worker.
        if unsafe { SetStdHandle(STD_OUTPUT_HANDLE, nul_handle) } == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `SetStdHandle` failed, so we still uniquely own `nul_handle`.
            unsafe {
                let _ = CloseHandle(nul_handle);
            }
            return Err(err);
        }
        Ok(Box::new(protocol))
    }

    unsafe fn load_sym<T>(lib: *mut c_void, symbol: &CStr) -> Option<T> {
        const {
            assert!(
                std::mem::size_of::<T>() == std::mem::size_of::<*mut c_void>(),
                "OpenCL symbol target type must be pointer-sized"
            );
        }
        // SAFETY: Caller guarantees `lib` is an open dynamic library handle and `symbol` is a
        // valid NUL-terminated C string.
        #[cfg(target_os = "linux")]
        let raw = unsafe { dlsym(lib, symbol.as_ptr()) };
        // SAFETY: Caller guarantees `lib` is an open Win32 module handle and `symbol` is a valid
        // NUL-terminated ASCII export name.
        #[cfg(target_os = "windows")]
        let raw = unsafe { GetProcAddress(lib, symbol.as_ptr()) };
        if raw.is_null() {
            None
        } else {
            // SAFETY: `raw` is non-null, `size_of::<T>() == size_of::<*mut c_void>()` is checked
            // at compile time, and caller specifies the matching OpenCL C function pointer ABI `T`.
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&raw) })
        }
    }

    pub struct HeadlessLinuxGpu {
        device_name: String,
        max_work_group_size: usize,
        inner: Mutex<OpenClSession>,
    }

    impl HeadlessLinuxGpu {
        pub fn probe() -> Option<Self> {
            // SAFETY: Opens the system OpenCL ICD library using static system-only paths.
            let lib = unsafe { open_opencl_library() };
            if lib.is_null() {
                return None;
            }

            // SAFETY: `lib` is a non-null OpenCL handle; all symbols are resolved with exact
            // OpenCL C ABI signatures, every buffer/output pointer is validly aligned and sized,
            // and all partial OpenCL resources are released on every early-return path.
            unsafe {
                let Some(get_platforms) = load_sym::<FnGetPlatformIDs>(lib, c"clGetPlatformIDs")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(get_devices) = load_sym::<FnGetDeviceIDs>(lib, c"clGetDeviceIDs") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(get_info) = load_sym::<FnGetDeviceInfo>(lib, c"clGetDeviceInfo") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(create_ctx) = load_sym::<FnCreateContext>(lib, c"clCreateContext") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(create_queue) =
                    load_sym::<FnCreateCommandQueue>(lib, c"clCreateCommandQueue")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(create_prog) =
                    load_sym::<FnCreateProgramWithSource>(lib, c"clCreateProgramWithSource")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(build_prog) = load_sym::<FnBuildProgram>(lib, c"clBuildProgram") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(create_kernel) = load_sym::<FnCreateKernel>(lib, c"clCreateKernel") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(create_buf) = load_sym::<FnCreateBuffer>(lib, c"clCreateBuffer") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(enqueue_write) =
                    load_sym::<FnEnqueueWriteBuffer>(lib, c"clEnqueueWriteBuffer")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(enqueue_read) =
                    load_sym::<FnEnqueueReadBuffer>(lib, c"clEnqueueReadBuffer")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(set_arg) = load_sym::<FnSetKernelArg>(lib, c"clSetKernelArg") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(enqueue_nd) =
                    load_sym::<FnEnqueueNDRangeKernel>(lib, c"clEnqueueNDRangeKernel")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(finish) = load_sym::<FnFinish>(lib, c"clFinish") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(rel_mem) = load_sym::<FnReleaseHandle>(lib, c"clReleaseMemObject") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(rel_kernel) = load_sym::<FnReleaseHandle>(lib, c"clReleaseKernel") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(rel_prog) = load_sym::<FnReleaseHandle>(lib, c"clReleaseProgram") else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(rel_queue) = load_sym::<FnReleaseHandle>(lib, c"clReleaseCommandQueue")
                else {
                    close_opencl_library(lib);
                    return None;
                };
                let Some(rel_ctx) = load_sym::<FnReleaseHandle>(lib, c"clReleaseContext") else {
                    close_opencl_library(lib);
                    return None;
                };

                let mut platforms = [ptr::null_mut(); 8];
                let mut num_platforms = 0u32;
                if get_platforms(8, platforms.as_mut_ptr(), &mut num_platforms) != CL_SUCCESS
                    || num_platforms == 0
                {
                    close_opencl_library(lib);
                    return None;
                }

                let mut chosen_plat = ptr::null_mut();
                let mut chosen_dev = ptr::null_mut();
                for &plat in &platforms[..(num_platforms as usize).min(8)] {
                    if plat.is_null() {
                        continue;
                    }
                    let mut dev = ptr::null_mut();
                    let mut n_dev = 0u32;
                    if get_devices(plat, CL_DEVICE_TYPE_GPU, 1, &mut dev, &mut n_dev) == CL_SUCCESS
                        && n_dev > 0
                        && !dev.is_null()
                    {
                        chosen_plat = plat;
                        chosen_dev = dev;
                        break;
                    }
                }
                if chosen_dev.is_null() {
                    close_opencl_library(lib);
                    return None;
                }

                let mut name_buf = [0u8; 256];
                let mut actual_len = 0usize;
                let device_name = if get_info(
                    chosen_dev,
                    CL_DEVICE_NAME,
                    name_buf.len() - 1,
                    name_buf.as_mut_ptr().cast(),
                    &mut actual_len,
                ) == CL_SUCCESS
                {
                    let end = name_buf
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(actual_len.min(name_buf.len() - 1));
                    super::sanitize_device_name(&String::from_utf8_lossy(&name_buf[..end]))
                } else {
                    "OpenCL GPU".to_owned()
                };

                const CL_CONTEXT_PLATFORM: isize = 0x1084;
                let ctx_props: [isize; 3] = [CL_CONTEXT_PLATFORM, chosen_plat as isize, 0];
                let mut err = CL_SUCCESS;
                let ctx = create_ctx(
                    ctx_props.as_ptr(),
                    1,
                    &chosen_dev,
                    ptr::null(),
                    ptr::null_mut(),
                    &mut err,
                );
                if ctx.is_null() || err != CL_SUCCESS {
                    if !ctx.is_null() {
                        let _ = rel_ctx(ctx);
                    }
                    close_opencl_library(lib);
                    return None;
                }

                err = CL_SUCCESS;
                let queue = create_queue(ctx, chosen_dev, 0, &mut err);
                if queue.is_null() || err != CL_SUCCESS {
                    if !queue.is_null() {
                        let _ = rel_queue(queue);
                    }
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }

                let src_ptr = OPENCL_ZK_FOLD_KERNEL_SRC.as_ptr().cast::<c_char>();
                let src_len = OPENCL_ZK_FOLD_KERNEL_SRC.len();
                err = CL_SUCCESS;
                let program = create_prog(ctx, 1, &src_ptr, &src_len, &mut err);
                if program.is_null() || err != CL_SUCCESS {
                    if !program.is_null() {
                        let _ = rel_prog(program);
                    }
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }
                if build_prog(
                    program,
                    1,
                    &chosen_dev,
                    c"".as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }

                err = CL_SUCCESS;
                let kernel = create_kernel(program, c"zk_fold_search".as_ptr(), &mut err);
                if kernel.is_null() || err != CL_SUCCESS {
                    if !kernel.is_null() {
                        let _ = rel_kernel(kernel);
                    }
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }

                let mut dev_max_wg = 0usize;
                let mut ret_sz = 0usize;
                let _ = get_info(
                    chosen_dev,
                    CL_DEVICE_MAX_WORK_GROUP_SIZE,
                    std::mem::size_of::<usize>(),
                    (&mut dev_max_wg as *mut usize).cast(),
                    &mut ret_sz,
                );
                let mut kern_max_wg = 0usize;
                if let Some(get_kwg) =
                    load_sym::<FnGetKernelWorkGroupInfo>(lib, c"clGetKernelWorkGroupInfo")
                {
                    let _ = get_kwg(
                        kernel,
                        chosen_dev,
                        CL_KERNEL_WORK_GROUP_SIZE,
                        std::mem::size_of::<usize>(),
                        (&mut kern_max_wg as *mut usize).cast(),
                        &mut ret_sz,
                    );
                }
                let max_work_group_size = match (dev_max_wg, kern_max_wg) {
                    (0, 0) => 64,
                    (d, 0) => d.min(256),
                    (0, k) => k.min(256),
                    (d, k) => d.min(k).min(256),
                };

                let mut params_err = CL_SUCCESS;
                let params_buf = create_buf(
                    ctx,
                    CL_MEM_READ_ONLY,
                    12 * 4,
                    ptr::null_mut(),
                    &mut params_err,
                );
                if params_buf.is_null() || params_err != CL_SUCCESS {
                    if !params_buf.is_null() {
                        let _ = rel_mem(params_buf);
                    }
                    let _ = rel_kernel(kernel);
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }
                let mut out_err = CL_SUCCESS;
                let out_buf =
                    create_buf(ctx, CL_MEM_READ_WRITE, 4 * 4, ptr::null_mut(), &mut out_err);
                if out_buf.is_null() || out_err != CL_SUCCESS {
                    let _ = rel_mem(params_buf);
                    if !out_buf.is_null() {
                        let _ = rel_mem(out_buf);
                    }
                    let _ = rel_kernel(kernel);
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    close_opencl_library(lib);
                    return None;
                }

                #[cfg(target_os = "linux")]
                let label = format!("{device_name} (Linux Headless OpenCL)");
                #[cfg(target_os = "windows")]
                let label = format!("{device_name} (Windows Headless OpenCL)");

                Some(Self {
                    device_name: label,
                    max_work_group_size,
                    inner: Mutex::new(OpenClSession {
                        lib,
                        ctx,
                        queue,
                        program,
                        kernel,
                        params_buf,
                        out_buf,
                        enqueue_write,
                        enqueue_read,
                        set_arg,
                        enqueue_nd,
                        finish,
                        rel_mem,
                        rel_kernel,
                        rel_prog,
                        rel_queue,
                        rel_ctx,
                    }),
                })
            }
        }

        pub fn device_name(&self) -> &str {
            &self.device_name
        }

        pub fn search_zk_fold_batch(
            &self,
            context_hash: &[u8; 32],
            base_nonce: u64,
            batch_threads: u32,
            min_zero_bits: u32,
        ) -> Option<(u64, u32)> {
            let (clamped_threads, global_work_size, local_work_size) =
                clamp_work_sizes(batch_threads, self.max_work_group_size)?;
            let mut params = [0u32; 12];
            for (i, slot) in params.iter_mut().take(8).enumerate() {
                *slot = u32::from_be_bytes(context_hash[i * 4..i * 4 + 4].try_into().ok()?);
            }
            params[8] = (base_nonce & 0xffff_ffff) as u32;
            params[9] = (base_nonce >> 32) as u32;
            params[10] = min_zero_bits;
            params[11] = clamped_threads;
            let zero_out = [0u32; 4];
            let mut read_out = [0u32; 4];

            let guard = self.inner.lock().ok()?;
            // SAFETY: `guard` exclusively serializes access to valid OpenCL session handles,
            // `params` (48 bytes), `zero_out` (16 bytes), and `read_out` (16 bytes) match the
            // allocated device buffer sizes, and `clFinish` completes before reading `read_out`.
            unsafe {
                if (guard.enqueue_write)(
                    guard.queue,
                    guard.params_buf,
                    1,
                    0,
                    48,
                    params.as_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.enqueue_write)(
                    guard.queue,
                    guard.out_buf,
                    1,
                    0,
                    16,
                    zero_out.as_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.set_arg)(
                    guard.kernel,
                    0,
                    std::mem::size_of::<*mut c_void>(),
                    (&guard.params_buf as *const *mut c_void).cast(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.set_arg)(
                    guard.kernel,
                    1,
                    std::mem::size_of::<*mut c_void>(),
                    (&guard.out_buf as *const *mut c_void).cast(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.enqueue_nd)(
                    guard.queue,
                    guard.kernel,
                    1,
                    ptr::null(),
                    &global_work_size,
                    &local_work_size,
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.finish)(guard.queue) != CL_SUCCESS {
                    return None;
                }
                if (guard.enqueue_read)(
                    guard.queue,
                    guard.out_buf,
                    1,
                    0,
                    16,
                    read_out.as_mut_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
            }
            if read_out[1] == 0 && read_out[0] == 0 {
                return None;
            }
            Some(unpack_opencl_winner(base_nonce, read_out[0]))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod imp {
    /// Other systems have no OpenCL path here: the worker only reports that it has no device.
    pub(crate) fn prepare_worker_process() -> std::io::Result<Box<dyn std::io::Write>> {
        Ok(Box::new(std::io::stdout()))
    }

    pub struct HeadlessLinuxGpu {
        _private: (),
    }

    impl HeadlessLinuxGpu {
        /// Non-Linux builds use `wgpu` inside `xcr-desktop`; headless `dlopen` targets Linux servers.
        pub fn probe() -> Option<Self> {
            None
        }

        pub fn device_name(&self) -> &str {
            ""
        }

        pub fn search_zk_fold_batch(
            &self,
            _context_hash: &[u8; 32],
            _base_nonce: u64,
            _batch_threads: u32,
            _min_zero_bits: u32,
        ) -> Option<(u64, u32)> {
            None
        }
    }
}

pub use imp::HeadlessLinuxGpu;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencl_kernel_source_contains_canonical_sha256_and_entry_point() {
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("__kernel void zk_fold_search"));
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("0x428a2f98u"));
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("atomic_max(&out_best[0], packed)"));
        assert!(!OPENCL_ZK_FOLD_KERNEL_SRC.contains("out_best[2]"));
        // Verify graceful runtime probe never panics even on CPU-only machines:
        let _ = HeadlessLinuxGpu::probe();
    }

    #[test]
    fn atomic_winner_packing_and_workgroup_clamping_prevent_tearing_and_overflow() {
        // Cross 32-bit boundary on base_nonce with maximum 24-bit gid:
        let base = 0xffff_ffffu64;
        let gid = MAX_OPENCL_BATCH_THREADS;
        let zeros = 29u32;
        let packed = (zeros << 24) | (gid & 0x00ff_ffff);
        assert_eq!(
            unpack_opencl_winner(base, packed),
            (base + gid as u64, zeros)
        );

        // Zero batch_threads returns None; oversized batch_threads clamps to MAX_OPENCL_BATCH_THREADS:
        assert_eq!(clamp_work_sizes(0, 256), None);
        let (clamped, gws, lws) = clamp_work_sizes(u32::MAX, 256).unwrap();
        assert_eq!(clamped, MAX_OPENCL_BATCH_THREADS);
        assert_eq!(lws, 256);
        assert_eq!(gws % lws, 0);
        assert!(gws >= clamped as usize);

        // Non-power-of-two kernel max work-group size (e.g. 192 due to register pressure) rounds down to 128:
        let (c2, gws2, lws2) = clamp_work_sizes(500, 192).unwrap();
        assert_eq!(c2, 500);
        assert_eq!(lws2, 128);
        assert_eq!(gws2, 512);
    }

    #[test]
    fn opencl_dynamic_loader_enforces_system32_and_absolute_paths_node_19() {
        for candidate in LINUX_OPENCL_SYSTEM_PATHS {
            assert_eq!(
                candidate.to_bytes().first(),
                Some(&b'/'),
                "Linux OpenCL candidate {candidate:?} must be an absolute system path"
            );
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(imp::LOAD_LIBRARY_SEARCH_SYSTEM32, 0x0000_0800);
            let dir = std::env::temp_dir().join(format!("xcr-gpu-node19-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let planted = dir.join("XcrPlantedOpenClTest.dll");
            std::fs::write(&planted, b"MZ-not-in-system32").unwrap();
            let mut planted_wide: Vec<u16> = "XcrPlantedOpenClTest.dll".encode_utf16().collect();
            planted_wide.push(0);
            // SAFETY: `planted_wide` is NUL-terminated UTF-16.
            let h = unsafe { imp::load_system32_dll(&planted_wide) };
            assert!(
                h.is_null(),
                "LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32) must not load non-System32 DLL"
            );
            let mut kernel32_wide: Vec<u16> = "kernel32.dll".encode_utf16().collect();
            kernel32_wide.push(0);
            // SAFETY: `kernel32_wide` is NUL-terminated UTF-16.
            let k32 = unsafe { imp::load_system32_dll(&kernel32_wide) };
            assert!(!k32.is_null(), "System32 kernel32.dll must load cleanly");
            // SAFETY: `k32` was returned non-null by `load_system32_dll` above.
            unsafe { imp::close_dll(k32) };
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn sanitize_device_name_strips_control_chars_without_self_dos() {
        assert_eq!(
            sanitize_device_name("  NVIDIA\tRTX\x1b[31m4090\r\n "),
            "NVIDIA RTX [31m4090"
        );
        assert_eq!(sanitize_device_name("\x00\t\n\r"), "OpenCL GPU");
        assert!(
            !sanitize_device_name("AMD\x07Radeon\x1b[0m")
                .chars()
                .any(char::is_control)
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_prepare_worker_process_isolates_protocol_from_stdout_noise_m05() {
        use std::io::Write;
        const SUBPROC_ENV: &str = "XCR_GPU_SYS_TEST_PREPARE_SUBPROC";
        const SENTINEL: &[u8] = b"\x00XCR_PROTO_START\x00";
        const NOISE: &str = "DRIVER NOISE THAT MUST NOT CORRUPT FRAMES";
        if std::env::var_os(SUBPROC_ENV).is_some() {
            unsafe extern "C" {
                fn puts(s: *const std::ffi::c_char) -> i32;
                fn _write(fd: i32, buf: *const std::ffi::c_void, count: u32) -> i32;
                fn fflush(stream: *mut std::ffi::c_void) -> i32;
            }
            const CRT_NOISE: &[u8] = b"UCRT_FD1_OPENCL_ICD_PRINTF_NOISE\n\0";
            let mut protocol = imp::prepare_worker_process().expect("prepare_worker_process");
            // Simulated noisy OpenCL driver writing via Rust stdout (Win32 STD_OUTPUT_HANDLE),
            // UCRT stdio `puts`, and UCRT POSIX `fd 1` `_write` MUST all go to NUL (`LO-07`).
            println!("{NOISE}");
            let _ = std::io::stdout().flush();
            // SAFETY: `CRT_NOISE` is a static NUL-terminated byte slice and `fflush(NULL)`
            // flushes all open UCRT output streams.
            unsafe {
                let _ = puts(CRT_NOISE.as_ptr().cast());
                let _ = _write(1, CRT_NOISE.as_ptr().cast(), (CRT_NOISE.len() - 1) as u32);
                let _ = fflush(std::ptr::null_mut());
            }
            // Protocol writes on the duplicated private handle must arrive intact.
            protocol.write_all(SENTINEL).expect("write sentinel");
            worker::write_message(
                &mut protocol,
                &worker::WorkerMessage::NoDevice {
                    version: worker::PROTOCOL_VERSION,
                },
            )
            .expect("write protocol frame");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let mut cmd = worker::configure_worker_command(
            &exe,
            &[
                std::ffi::OsString::from("--exact"),
                std::ffi::OsString::from(
                    "tests::windows_prepare_worker_process_isolates_protocol_from_stdout_noise_m05",
                ),
            ],
            &["SystemRoot", "WINDIR"],
        );
        cmd.env(SUBPROC_ENV, "1");
        cmd.stdin(std::process::Stdio::null());
        let output = cmd.output().expect("spawn isolated worker subproc");
        assert!(output.status.success(), "subproc failed: {output:?}");
        assert!(
            !output
                .stdout
                .windows(NOISE.len())
                .any(|w| w == NOISE.as_bytes()),
            "stdout noise must be redirected to NUL, got {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            !output
                .stdout
                .windows(b"UCRT_FD1_OPENCL_ICD_PRINTF_NOISE".len())
                .any(|w| w == b"UCRT_FD1_OPENCL_ICD_PRINTF_NOISE"),
            "LO-07: UCRT fd 1 / puts noise must be redirected to NUL, got {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        // Skip libtest's pre-test header (`running 1 test\n`) printed before our test ran.
        let pos = output
            .stdout
            .windows(SENTINEL.len())
            .position(|w| w == SENTINEL)
            .expect("protocol sentinel must arrive on duplicated handle");
        let mut slice = &output.stdout[pos + SENTINEL.len()..];
        let msg = worker::read_message(&mut slice)
            .expect("clean protocol frame without driver noise")
            .expect("NoDevice message");
        assert_eq!(
            msg,
            worker::WorkerMessage::NoDevice {
                version: worker::PROTOCOL_VERSION
            }
        );
        assert!(
            slice.is_empty(),
            "post-prepare stdout noise (including libtest summary) must go to NUL, got {slice:?}"
        );
    }
}
