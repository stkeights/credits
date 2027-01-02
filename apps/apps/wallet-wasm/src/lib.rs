// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency WebAssembly (`wasm32-unknown-unknown`) FFI wrapper around [`core`].
//!
//! All cryptographic operations live inside `#![forbid(unsafe_code)]` [`core`]; this file
//! contains only the minimal linear-memory C ABI shim (`wasm_alloc`, `wasm_free`, and the
//! `xcr_wallet_*` entrypoints returning UTF-8 JSON into a single thread-local result buffer).

extern crate alloc;

pub mod core;

use std::cell::RefCell;

use xcr_crypto::keystore_codec::KEYSTORE_SLOT_LEN;

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_result(bytes: Vec<u8>) -> i32 {
    let len = i32::try_from(bytes.len()).unwrap_or(-1);
    LAST_RESULT.with(|cell| {
        let mut guard = cell.borrow_mut();
        xcr_crypto::zeroize_bytes(&mut guard);
        *guard = bytes;
    });
    len
}

fn store_json(json: String) -> i32 {
    store_result(json.into_bytes())
}

/// Allocates `len` zeroed bytes in WASM linear memory for host-to-WASM argument passing.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > 4 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    let mut buf = vec![0u8; len];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Zeroizes and frees a buffer previously allocated by [`wasm_alloc`].
///
/// # Safety
/// `ptr` must have been returned by [`wasm_alloc`] with the exact same `len` and not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: Caller guarantees `ptr` came from `wasm_alloc(len)` with exact capacity `len`.
    let mut buf = unsafe { Vec::from_raw_parts(ptr, len, len) };
    xcr_crypto::zeroize_bytes(&mut buf);
}

/// Pointer to the UTF-8 JSON or binary output of the most recent `xcr_wallet_*` call.
#[unsafe(no_mangle)]
pub extern "C" fn xcr_last_result_ptr() -> *const u8 {
    LAST_RESULT.with(|cell| cell.borrow().as_ptr())
}

/// Byte length of the most recent `xcr_wallet_*` output buffer.
#[unsafe(no_mangle)]
pub extern "C" fn xcr_last_result_len() -> usize {
    LAST_RESULT.with(|cell| cell.borrow().len())
}

/// Wipes the shared result buffer (call right after reading sensitive outputs such as seeds).
#[unsafe(no_mangle)]
pub extern "C" fn xcr_clear_result() {
    LAST_RESULT.with(|cell| {
        let mut guard = cell.borrow_mut();
        xcr_crypto::zeroize_bytes(&mut guard);
        guard.clear();
    });
}

/// Derives a fresh version-marked master seed + public wallet coordinates from 32 random bytes.
///
/// # Safety
/// `entropy_ptr` must point to 32 readable bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_create(entropy_ptr: *const u8, network_id: u8) -> i32 {
    if entropy_ptr.is_null() {
        return store_json(core::json_error("null entropy pointer"));
    }
    // SAFETY: Caller provides a valid 32-byte entropy slice.
    let slice = unsafe { std::slice::from_raw_parts(entropy_ptr, 32) };
    let mut entropy = [0u8; 32];
    entropy.copy_from_slice(slice);
    let out = match core::create_wallet_from_entropy(&entropy, network_id) {
        Ok(w) => w.to_json(),
        Err(e) => core::json_error(e),
    };
    xcr_crypto::zeroize_bytes(&mut entropy);
    store_json(out)
}

/// Derives public wallet coordinates from an existing 32-byte master seed.
///
/// # Safety
/// `seed_ptr` must point to 32 readable bytes in WASM linear memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_from_seed(seed_ptr: *const u8, network_id: u8) -> i32 {
    if seed_ptr.is_null() {
        return store_json(core::json_error("null seed pointer"));
    }
    // SAFETY: Caller provides a valid 32-byte master seed slice.
    let slice = unsafe { std::slice::from_raw_parts(seed_ptr, 32) };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice);
    let out = core::derive_wallet_from_master_seed(&seed, network_id).to_json();
    xcr_crypto::zeroize_bytes(&mut seed);
    store_json(out)
}

/// Encrypts a 32-byte master seed into a standard 150-byte `XCRENC06` `.xcrwallet` binary blob
/// (returned as JSON `{"blob_hex":"..."}`).
///
/// # Safety
/// Pointers must reference valid slices of `32`, `pass_len`, `16`, and `65` bytes respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_encrypt_xcrenc06(
    seed_ptr: *const u8,
    pass_ptr: *const u8,
    pass_len: usize,
    salt_ptr: *const u8,
    noise_ptr: *const u8,
    slot_index: usize,
) -> i32 {
    if seed_ptr.is_null() || pass_ptr.is_null() || salt_ptr.is_null() || noise_ptr.is_null() {
        return store_json(core::json_error("null argument pointer"));
    }
    if pass_len > 1024 {
        return store_json(core::json_error("passphrase exceeds 1024 bytes"));
    }
    // SAFETY: Caller guarantees valid memory regions matching exact parameter sizes.
    let seed_slice = unsafe { std::slice::from_raw_parts(seed_ptr, 32) };
    let pass_slice = unsafe { std::slice::from_raw_parts(pass_ptr, pass_len) };
    let salt_slice = unsafe { std::slice::from_raw_parts(salt_ptr, 16) };
    let noise_slice = unsafe { std::slice::from_raw_parts(noise_ptr, KEYSTORE_SLOT_LEN) };
    let Ok(pass) = std::str::from_utf8(pass_slice) else {
        return store_json(core::json_error("passphrase must be valid UTF-8"));
    };
    let mut seed = [0u8; 32];
    let mut salt = [0u8; 16];
    let mut noise = [0u8; KEYSTORE_SLOT_LEN];
    seed.copy_from_slice(seed_slice);
    salt.copy_from_slice(salt_slice);
    noise.copy_from_slice(noise_slice);
    let out = match core::encrypt_wallet_xcrenc06(&seed, pass, salt, noise, slot_index) {
        Ok(blob) => format!(r#"{{"blob_hex":"{}"}}"#, core::bytes_to_hex(&blob)),
        Err(e) => core::json_error(&core::keystore_err_text(e)),
    };
    xcr_crypto::zeroize_bytes(&mut seed);
    store_json(out)
}

/// Decrypts an `.xcrwallet` (`XCRENC01`–`XCRENC06` or `XCRSEED1`) binary blob and returns derived
/// wallet JSON for `network_id`.
///
/// # Safety
/// Pointers must reference valid slices of `blob_len` and `pass_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_decrypt_xcrenc06(
    blob_ptr: *const u8,
    blob_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    network_id: u8,
) -> i32 {
    if blob_ptr.is_null() || blob_len == 0 || blob_len > 4096 {
        return store_json(core::json_error("invalid wallet blob length"));
    }
    // SAFETY: Caller guarantees valid slices for `blob` and `pass`.
    let blob = unsafe { std::slice::from_raw_parts(blob_ptr, blob_len) };
    let pass_opt = if pass_ptr.is_null() || pass_len == 0 {
        None
    } else if pass_len <= 1024 {
        let pass_slice = unsafe { std::slice::from_raw_parts(pass_ptr, pass_len) };
        match std::str::from_utf8(pass_slice) {
            Ok(s) => Some(s),
            Err(_) => return store_json(core::json_error("passphrase must be valid UTF-8")),
        }
    } else {
        return store_json(core::json_error("passphrase exceeds 1024 bytes"));
    };
    let out = match core::decrypt_wallet_blob(blob, pass_opt) {
        Ok(mut seed) => {
            let json = core::derive_wallet_from_master_seed(&seed, network_id).to_json();
            xcr_crypto::zeroize_bytes(&mut seed);
            json
        }
        Err(e) => core::json_error(&core::keystore_err_text(e)),
    };
    store_json(out)
}

/// Returns `1` if the UTF-8 address string is a valid checksummed Credits payable address, else `0`.
///
/// # Safety
/// `addr_ptr` must reference `addr_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_validate_address(addr_ptr: *const u8, addr_len: usize) -> i32 {
    if addr_ptr.is_null() || addr_len == 0 || addr_len > 256 {
        return 0;
    }
    // SAFETY: Caller guarantees valid UTF-8 slice of length `addr_len`.
    let slice = unsafe { std::slice::from_raw_parts(addr_ptr, addr_len) };
    match std::str::from_utf8(slice) {
        Ok(s) if core::is_valid_payable_address(s) => 1,
        _ => 0,
    }
}

/// Signs a client-side `FastTransfer` + 672-byte Bulletproof + Hybrid ML-DSA-65 signature.
///
/// # Safety
/// `seed_ptr` (`32` B), `to_ptr` (`to_len` B), and `entropy_ptr` (`32` B) must be valid slices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xcr_wallet_sign_fast_transfer(
    seed_ptr: *const u8,
    network_id: u8,
    to_ptr: *const u8,
    to_len: usize,
    amount_bits_lo: u64,
    amount_bits_hi: u64,
    fee_bits_lo: u64,
    fee_bits_hi: u64,
    nonce: u64,
    entropy_ptr: *const u8,
) -> i32 {
    if seed_ptr.is_null() || to_ptr.is_null() || entropy_ptr.is_null() || to_len > 256 {
        return store_json(core::json_error("invalid signing arguments"));
    }
    // SAFETY: Caller guarantees valid byte slices matching exact lengths.
    let seed_slice = unsafe { std::slice::from_raw_parts(seed_ptr, 32) };
    let to_slice = unsafe { std::slice::from_raw_parts(to_ptr, to_len) };
    let ent_slice = unsafe { std::slice::from_raw_parts(entropy_ptr, 32) };
    let Ok(to_str) = std::str::from_utf8(to_slice) else {
        return store_json(core::json_error("recipient address must be valid UTF-8"));
    };
    let mut seed = [0u8; 32];
    let mut entropy = [0u8; 32];
    seed.copy_from_slice(seed_slice);
    entropy.copy_from_slice(ent_slice);
    let amount_bits = u128::from(amount_bits_lo) | (u128::from(amount_bits_hi) << 64);
    let fee_bits = u128::from(fee_bits_lo) | (u128::from(fee_bits_hi) << 64);

    let out = match core::sign_fast_transfer(
        &seed,
        network_id,
        to_str,
        amount_bits,
        fee_bits,
        nonce,
        &entropy,
    ) {
        Ok(signed) => signed.to_json(),
        Err(e) => core::json_error(e),
    };
    xcr_crypto::zeroize_bytes(&mut seed);
    xcr_crypto::zeroize_bytes(&mut entropy);
    store_json(out)
}
