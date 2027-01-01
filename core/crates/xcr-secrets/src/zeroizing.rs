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

//! Canonical drop-zeroizing secret wrappers (`ZeroizingBytes`, `ZeroizingString`,
//! `SecretInputBuf`) shared across `xcr-core` and `xcr-console`.
//!
//! Every wrapper:
//! - Overwrites its entire backing heap allocation (live bytes AND spare capacity) on [`Drop`]
//!   and on [`clear`](ZeroizingBytes::clear) using `xcr_csprng`'s volatile writes + `SeqCst`
//!   compiler fence (`wipe_bytes` / `wipe_vec`).
//! - Redacts [`fmt::Debug`] output unconditionally as `"[REDACTED]"` so secrets are never
//!   emitted into logs, traces, or panic messages.
//! - Uses constant-time byte comparisons for equality where implemented.

use std::fmt;
use std::io::{self, Read};
use std::ops::{Deref, DerefMut};

use xcr_crypto::ct_eq_slice;
use xcr_csprng::{Zeroize, wipe_bytes, wipe_vec};

use crate::passphrase::ZeroizingPassphrase;

/// Default initial heap capacity (`512` bytes) for interactive passphrase / secret line reads
/// so typical secrets never reallocate on the heap.
pub const DEFAULT_SECRET_LINE_CAPACITY: usize = 512;

/// Hard upper bound (`1 MiB`) on a single secret input line read by [`read_line_unbuffered`].
pub const MAX_SECRET_LINE_BYTES: usize = 1024 * 1024;

/// A heap byte buffer holding secret material whose entire allocation (live bytes and spare
/// capacity) is volatile-zeroized on [`Drop`], on [`Self::clear`], on zeroizing growth, and on
/// UTF-8 conversion failure.
///
/// [`fmt::Debug`] always prints `"[REDACTED]"`, and equality uses constant-time comparison.
#[derive(Default)]
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    /// Wraps an existing `Vec<u8>` without copying or reallocating.
    #[inline]
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Alias for [`Self::new`], wrapping an existing `Vec<u8>` without copying.
    #[inline]
    #[must_use]
    pub const fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Preallocates a zeroizing byte buffer with at least `capacity` bytes so normal appends
    /// never trigger a heap reallocation.
    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Borrows the live secret bytes.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Mutably borrows the live secret bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Mutably borrows the underlying `Vec<u8>` for framing helpers that encode directly into a
    /// reusable buffer. Callers should avoid unexpected growth reallocations or call
    /// [`Self::clear`] immediately after use.
    #[inline]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    /// Volatile-zeroizes the entire allocation (live bytes + spare capacity) in place without
    /// reallocating, then resets length to `0`.
    #[inline]
    pub fn clear(&mut self) {
        wipe_vec(&mut self.0);
    }

    /// Appends one byte if spare capacity is available; never reallocates. Returns `false` if
    /// the buffer is already at capacity.
    #[inline]
    pub fn try_push_fixed(&mut self, byte: u8) -> bool {
        if self.0.len() >= self.0.capacity() {
            return false;
        }
        self.0.push(byte);
        true
    }

    /// Appends `slice` if spare capacity is available; never reallocates. Returns `false` if
    /// `slice` would exceed existing capacity.
    #[inline]
    pub fn try_extend_fixed(&mut self, slice: &[u8]) -> bool {
        if self.0.len().saturating_add(slice.len()) > self.0.capacity() {
            return false;
        }
        self.0.extend_from_slice(slice);
        true
    }

    /// Appends one byte up to `max_len`. If capacity growth is required, allocates a fresh
    /// buffer, copies the bytes, and explicitly volatile-zeroizes the previous allocation before
    /// freeing it so stale secret prefixes never linger on the heap.
    pub fn push_zeroizing(&mut self, byte: u8, max_len: usize) -> io::Result<()> {
        if self.0.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "secret input exceeds maximum allowed length",
            ));
        }
        if self.0.len() == self.0.capacity() {
            let new_cap = self.0.capacity().max(256).saturating_mul(2).min(max_len);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            let mut old = std::mem::replace(&mut self.0, next);
            wipe_vec(&mut old);
        }
        self.0.push(byte);
        Ok(())
    }

    /// Appends `slice` up to `max_len`, volatile-zeroizing the prior allocation if growth is
    /// required.
    pub fn extend_zeroizing(&mut self, slice: &[u8], max_len: usize) -> io::Result<()> {
        let needed = self.0.len().saturating_add(slice.len());
        if needed > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "secret input exceeds maximum allowed length",
            ));
        }
        if needed > self.0.capacity() {
            let new_cap = self
                .0
                .capacity()
                .max(256)
                .saturating_mul(2)
                .max(needed)
                .min(max_len);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            let mut old = std::mem::replace(&mut self.0, next);
            wipe_vec(&mut old);
        }
        self.0.extend_from_slice(slice);
        Ok(())
    }

    /// Removes a single trailing `b'\r'` byte (as in CRLF line endings), volatile-zeroizing the
    /// removed byte slot in place before shrinking length.
    pub fn strip_trailing_cr(&mut self) {
        if let Some(last) = self.0.last_mut()
            && *last == b'\r'
        {
            wipe_bytes(std::slice::from_mut(last));
            self.0.pop();
        }
    }

    /// Converts into a [`ZeroizingString`] without copying. On invalid UTF-8, volatile-zeroizes
    /// the raw buffer before returning `Err(InvalidData)`.
    pub fn into_zeroizing_string(mut self) -> io::Result<ZeroizingString> {
        let bytes = std::mem::take(&mut self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Ok(ZeroizingString::new(s)),
            Err(e) => {
                let mut bad = e.into_bytes();
                wipe_vec(&mut bad);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "secret input is not valid UTF-8",
                ))
            }
        }
    }

    /// Converts into a [`ZeroizingPassphrase`] without copying. On invalid UTF-8,
    /// volatile-zeroizes the raw buffer before returning `Err(InvalidData)`.
    pub fn into_passphrase(mut self) -> io::Result<ZeroizingPassphrase> {
        let bytes = std::mem::take(&mut self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Ok(ZeroizingPassphrase::new(s)),
            Err(e) => {
                let mut bad = e.into_bytes();
                wipe_vec(&mut bad);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "passphrase is not valid UTF-8",
                ))
            }
        }
    }

    /// Moves out the inner `Vec<u8>` (transferring responsibility for zeroization to the caller).
    #[inline]
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl From<Vec<u8>> for ZeroizingBytes {
    #[inline]
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<&[u8]> for ZeroizingBytes {
    #[inline]
    fn from(slice: &[u8]) -> Self {
        Self(slice.to_vec())
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingBytes {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for ZeroizingBytes {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl PartialEq for ZeroizingBytes {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl Eq for ZeroizingBytes {}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for ZeroizingBytes {
    #[inline]
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

/// A UTF-8 secret string whose underlying `Vec<u8>` bytes AND spare capacity are
/// volatile-zeroized on [`Drop`] and on [`Self::clear`].
///
/// [`fmt::Debug`] always prints `"[REDACTED]"`, and equality uses constant-time comparison.
#[derive(Clone, Default)]
pub struct ZeroizingString(String);

impl ZeroizingString {
    /// Wraps an existing `String` without copying.
    #[inline]
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// Preallocates a zeroizing string buffer with at least `capacity` bytes.
    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(String::with_capacity(capacity))
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    /// Returns a new [`ZeroizingString`] with leading and trailing whitespace trimmed, without
    /// leaving an unzeroed intermediate `String`.
    #[must_use]
    pub fn trimmed_owned(&self) -> Self {
        let trimmed = self.0.trim();
        let mut owned = String::with_capacity(trimmed.len());
        owned.push_str(trimmed);
        Self(owned)
    }

    /// Volatile-zeroizes every byte in the underlying allocation (live + spare capacity) in place
    /// without reallocating, then resets length to `0`.
    pub fn clear(&mut self) {
        self.0.zeroize();
    }

    /// Converts into a [`ZeroizingPassphrase`] without copying (stripping a single trailing line
    /// break as [`ZeroizingPassphrase::new`] does).
    #[inline]
    #[must_use]
    pub fn into_passphrase(mut self) -> ZeroizingPassphrase {
        ZeroizingPassphrase::new(std::mem::take(&mut self.0))
    }

    /// Converts into [`ZeroizingBytes`] without copying.
    #[inline]
    #[must_use]
    pub fn into_bytes(mut self) -> ZeroizingBytes {
        ZeroizingBytes::new(std::mem::take(&mut self.0).into_bytes())
    }
}

impl From<String> for ZeroizingString {
    #[inline]
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for ZeroizingString {
    #[inline]
    fn from(text: &str) -> Self {
        let mut owned = String::with_capacity(text.len());
        owned.push_str(text);
        Self(owned)
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for ZeroizingString {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingString {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl PartialEq for ZeroizingString {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for ZeroizingString {}

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for ZeroizingString {
    #[inline]
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        wipe_vec(&mut bytes);
    }
}

/// Preallocated, fixed-capacity, drop-zeroizing secret input buffer for interactive passphrases,
/// PINs, recovery phrases, and backup plates.
///
/// Design invariants:
/// - Preallocates its backing `Vec<u8>` up front and NEVER reallocates while typing or pushing
///   bytes, eliminating orphaned heap prefixes from `String::push` growth.
/// - Volatile-zeroizes popped UTF-8 bytes in place on [`Self::pop_char`] before shrinking length.
/// - Volatile-zeroizes the entire allocation (live + spare capacity) in place on [`Self::clear`],
///   [`Self::take_passphrase`], [`Self::take_zeroizing_string`], [`Self::take_trimmed`],
///   [`Self::take_bytes`], and [`Drop`].
/// - Intentionally omits `Clone` and redacts [`fmt::Debug`] output as `"[REDACTED]"`.
pub struct SecretInputBuf {
    bytes: Vec<u8>,
    max_chars: usize,
}

impl SecretInputBuf {
    /// Creates a preallocated secret input buffer capped at `max_chars` Unicode scalars and
    /// `byte_capacity` bytes (minimum `256` bytes so no reallocation occurs while typing).
    #[must_use]
    pub fn with_limits(max_chars: usize, byte_capacity: usize) -> Self {
        let cap = byte_capacity.max(256);
        Self {
            bytes: Vec::with_capacity(cap),
            max_chars,
        }
    }

    /// Creates a fixed-capacity secret buffer capped at exactly `byte_capacity.max(1)` bytes
    /// (for low-level raw line readers that enforce an exact fixed byte ceiling).
    #[must_use]
    pub fn with_fixed_capacity(byte_capacity: usize) -> Self {
        let cap = byte_capacity.max(1);
        Self {
            bytes: Vec::with_capacity(cap),
            max_chars: cap,
        }
    }

    /// Preallocated buffer for passphrases / PINs (up to `256` chars, `1 KiB` fixed heap buffer).
    #[must_use]
    pub fn passphrase() -> Self {
        Self::with_limits(256, 1024)
    }

    /// Preallocated buffer for 24-word recovery phrases (up to `512` chars, `2 KiB` fixed buffer).
    #[must_use]
    pub fn recovery_phrase() -> Self {
        Self::with_limits(512, 2048)
    }

    /// Preallocated buffer for recovery phrases or backup plates (up to `1024` chars, `4 KiB`).
    #[must_use]
    pub fn backup_plate() -> Self {
        Self::with_limits(1024, 4096)
    }

    /// Constructs a preallocated [`SecretInputBuf`] initialized from `text` without reallocating.
    #[must_use]
    pub fn from_secret_str(text: &str, max_chars: usize) -> Self {
        let cap = text.len().max(256);
        let mut bytes = Vec::with_capacity(cap);
        bytes.extend_from_slice(text.as_bytes());
        Self { bytes, max_chars }
    }

    /// Borrows the current buffer contents as UTF-8 (returning `""` if raw non-UTF-8 bytes were
    /// pushed via [`Self::try_push_byte`]).
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Borrows the raw live bytes.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn char_count(&self) -> usize {
        self.as_str().chars().count()
    }

    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    #[inline]
    #[must_use]
    pub const fn max_chars(&self) -> usize {
        self.max_chars
    }

    #[inline]
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    /// Appends one Unicode scalar `ch` if within `max_chars` and preallocated byte capacity.
    /// Never reallocates, and volatile-zeroizes its temporary 4-byte UTF-8 stack scratch buffer.
    pub fn push_char(&mut self, ch: char) -> bool {
        if self.char_count() >= self.max_chars {
            return false;
        }
        let need = ch.len_utf8();
        if self.bytes.len().saturating_add(need) > self.bytes.capacity() {
            return false;
        }
        let mut tmp = [0u8; 4];
        let encoded = ch.encode_utf8(&mut tmp);
        self.bytes.extend_from_slice(encoded.as_bytes());
        wipe_bytes(&mut tmp);
        true
    }

    /// Removes the last UTF-8 character, overwriting its bytes in place with volatile zeros
    /// BEFORE shrinking the buffer length. Returns `true` if a character was removed.
    pub fn pop_char(&mut self) -> bool {
        if let Some((idx, _)) = self.as_str().char_indices().next_back() {
            wipe_bytes(&mut self.bytes[idx..]);
            self.bytes.truncate(idx);
            true
        } else {
            false
        }
    }

    /// Appends one raw byte without ever reallocating. Returns `false` if full.
    #[inline]
    pub fn try_push_byte(&mut self, byte: u8) -> bool {
        if self.bytes.len() >= self.bytes.capacity() {
            return false;
        }
        self.bytes.push(byte);
        true
    }

    /// Appends raw bytes without ever reallocating. Returns `false` if `slice` exceeds remaining
    /// capacity.
    #[inline]
    pub fn try_extend_bytes(&mut self, slice: &[u8]) -> bool {
        if self.bytes.len().saturating_add(slice.len()) > self.bytes.capacity() {
            return false;
        }
        self.bytes.extend_from_slice(slice);
        true
    }

    /// Volatile-zeroizes every byte in the allocation (live + spare capacity) in place without
    /// reallocating, then resets length to `0`.
    pub fn clear(&mut self) {
        wipe_vec(&mut self.bytes);
    }

    /// Extracts a single exact-size [`ZeroizingPassphrase`] (trimming trailing `\r`/`\n`) and
    /// volatile-zeroizes this buffer in place.
    pub fn take_passphrase(&mut self) -> ZeroizingPassphrase {
        let trimmed = self.as_str().trim_end_matches(&['\r', '\n'][..]);
        let mut owned = String::with_capacity(trimmed.len());
        owned.push_str(trimmed);
        self.clear();
        ZeroizingPassphrase::new(owned)
    }

    /// Extracts a single exact-size [`ZeroizingString`] and volatile-zeroizes this buffer in
    /// place.
    pub fn take_zeroizing_string(&mut self) -> ZeroizingString {
        let text = self.as_str();
        let mut owned = String::with_capacity(text.len());
        owned.push_str(text);
        self.clear();
        ZeroizingString::new(owned)
    }

    /// Extracts a trimmed [`SecretInputBuf`] and volatile-zeroizes this buffer in place.
    pub fn take_trimmed(&mut self, max_chars: usize) -> Self {
        let out = Self::from_secret_str(self.as_str().trim(), max_chars);
        self.clear();
        out
    }

    /// Copies live bytes into an exact-size [`ZeroizingBytes`] and volatile-zeroizes this buffer
    /// in place (preserving this buffer's preallocated capacity for reuse).
    pub fn take_bytes(&mut self) -> ZeroizingBytes {
        let mut out = Vec::with_capacity(self.bytes.len());
        out.extend_from_slice(&self.bytes);
        self.clear();
        ZeroizingBytes::new(out)
    }
}

impl Deref for SecretInputBuf {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SecretInputBuf {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for SecretInputBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SecretInputBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for SecretInputBuf {
    #[inline]
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl Drop for SecretInputBuf {
    fn drop(&mut self) {
        wipe_vec(&mut self.bytes);
    }
}

/// Reads a single line unbuffered, one byte at a time, into a preallocated [`ZeroizingBytes`]
/// buffer capped at `max_bytes` (clamped to `1..=MAX_SECRET_LINE_BYTES`), without using
/// `BufReader` or `StdinLock::read_line`.
///
/// Returns `Ok(None)` immediately on EOF with zero bytes read; strips a single trailing `\n`
/// (and optional preceding `\r`).
pub fn read_line_unbuffered<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<ZeroizingBytes>> {
    let cap_limit = max_bytes.clamp(1, MAX_SECRET_LINE_BYTES);
    let initial_cap = DEFAULT_SECRET_LINE_CAPACITY.min(cap_limit);
    let mut buf = ZeroizingBytes::with_capacity(initial_cap);
    let mut byte = [0u8; 1];
    let mut saw_any = false;
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                wipe_bytes(&mut byte);
                return Ok(saw_any.then_some(buf));
            }
            Ok(_) => {
                saw_any = true;
                let b = byte[0];
                wipe_bytes(&mut byte);
                if b == b'\n' {
                    buf.strip_trailing_cr();
                    return Ok(Some(buf));
                }
                buf.push_zeroizing(b, cap_limit)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                wipe_bytes(&mut byte);
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn debug_output_is_always_redacted_for_all_zeroizing_wrappers() {
        let bytes = ZeroizingBytes::from_vec(b"top-secret-bytes-99".to_vec());
        assert_eq!(format!("{bytes:?}"), "[REDACTED]");
        assert_eq!(format!("{bytes:#?}"), "[REDACTED]");
        assert!(!format!("{bytes:?}").contains("secret"));

        let s = ZeroizingString::from("hunter2-passphrase");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(format!("{s:#?}"), "[REDACTED]");
        assert!(!format!("{s:?}").contains("hunter2"));

        let mut input = SecretInputBuf::passphrase();
        for ch in "ultra-secret-pin".chars() {
            assert!(input.push_char(ch));
        }
        assert_eq!(format!("{input:?}"), "[REDACTED]");
        assert_eq!(format!("{input:#?}"), "[REDACTED]");
        assert!(!format!("{input:?}").contains("ultra"));
    }

    #[test]
    fn zeroizing_bytes_supports_deref_as_ref_growth_utf8_and_clear_zeroization() {
        let mut buf = ZeroizingBytes::with_capacity(8);
        assert!(buf.is_empty());
        assert!(buf.try_push_fixed(b'a'));
        assert!(buf.try_extend_fixed(b"bc"));
        assert_eq!(&*buf, b"abc");
        assert_eq!(buf.as_ref(), b"abc");
        assert_eq!(buf, ZeroizingBytes::from(&b"abc"[..]));
        assert_ne!(buf, ZeroizingBytes::from(&b"abd"[..]));

        // Fixed push fails once capacity is reached without reallocating.
        let orig_ptr = buf.as_ptr();
        let orig_cap = buf.capacity();
        assert!(buf.try_extend_fixed(&[b'x'; 5]));
        assert!(!buf.try_push_fixed(b'y'));
        assert_eq!((buf.as_ptr(), buf.capacity()), (orig_ptr, orig_cap));

        // Zeroizing growth grows cleanly up to max_len and refuses exceeding max_len.
        buf.push_zeroizing(b'\r', 64).unwrap();
        assert_eq!(buf.last(), Some(&b'\r'));
        buf.strip_trailing_cr();
        assert_eq!(buf.len(), 8);
        assert!(buf.extend_zeroizing(&[b'z'; 64], 64).is_err());

        // `clear()` wipes in-place without reallocating.
        let ptr_before_clear = buf.as_ptr();
        let cap_before_clear = buf.capacity();
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(
            (buf.as_ptr(), buf.capacity()),
            (ptr_before_clear, cap_before_clear)
        );

        // Invalid UTF-8 fails cleanly with InvalidData (wiping raw bytes internally).
        let bad = ZeroizingBytes::from_vec(vec![0xff, 0xfe, 0xfd]);
        assert_eq!(
            bad.into_zeroizing_string().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let bad2 = ZeroizingBytes::from_vec(vec![0xff, 0xfe]);
        assert_eq!(
            bad2.into_passphrase().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn zeroizing_string_supports_deref_trimmed_clear_and_conversions() {
        let mut s = ZeroizingString::from("  correct horse  \n");
        assert_eq!(&*s, "  correct horse  \n");
        assert_eq!(
            <ZeroizingString as AsRef<str>>::as_ref(&s),
            "  correct horse  \n"
        );
        assert_eq!(s.trimmed_owned().as_str(), "correct horse");
        assert_eq!(s.trimmed_owned(), ZeroizingString::from("correct horse"));

        let ptr = s.as_ptr();
        let cap = s.capacity();
        s.clear();
        assert!(s.is_empty());
        assert_eq!((s.as_ptr(), s.capacity()), (ptr, cap));

        let pw = ZeroizingString::from("my-pass\r\n").into_passphrase();
        assert_eq!(pw.as_str(), "my-pass");

        let bytes = ZeroizingString::from("abc").into_bytes();
        assert_eq!(&*bytes, b"abc");
    }

    #[test]
    fn secret_input_buf_never_reallocates_and_wipes_on_pop_clear_and_take() {
        let mut buf = SecretInputBuf::passphrase();
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        assert!(cap >= 1024);

        for ch in "héllo🔑\n".chars() {
            assert!(buf.push_char(ch));
        }
        assert_eq!((buf.as_ptr(), buf.capacity()), (ptr, cap));
        assert_eq!(buf.as_str(), "héllo🔑\n");
        assert_eq!(buf.char_count(), 7);

        // Pop removes newline and multibyte emoji in place without reallocating.
        assert!(buf.pop_char());
        assert!(buf.pop_char());
        assert_eq!(buf.as_str(), "héllo");
        assert_eq!((buf.as_ptr(), buf.capacity()), (ptr, cap));

        // `take_passphrase` returns the secret and wipes `buf` in place.
        let pw = buf.take_passphrase();
        assert_eq!(pw.as_str(), "héllo");
        assert!(buf.is_empty());
        assert_eq!((buf.as_ptr(), buf.capacity()), (ptr, cap));

        // `take_zeroizing_string` and `take_trimmed` and `take_bytes` also wipe in place.
        let mut buf2 = SecretInputBuf::from_secret_str("  word one  ", 64);
        let trimmed = buf2.take_trimmed(64);
        assert!(buf2.is_empty());
        assert_eq!(trimmed.as_str(), "word one");

        let mut buf3 = SecretInputBuf::with_fixed_capacity(4);
        assert!(buf3.try_extend_bytes(b"1234"));
        assert!(!buf3.try_push_byte(b'5'));
        let taken = buf3.take_bytes();
        assert_eq!(&*taken, b"1234");
        assert!(buf3.is_empty());
    }

    #[test]
    fn drop_zeroization_invokes_volatile_wipe_via_zeroize_trait() {
        // Proves Drop executes `Zeroize::zeroize` on arbitrary wrappers and wipes live + spare
        // memory cleanly.
        struct DropSpy<'a> {
            buf: &'a mut [u8; 16],
            wiped: &'a mut bool,
        }
        impl Zeroize for DropSpy<'_> {
            fn zeroize(&mut self) {
                wipe_bytes(self.buf);
                *self.wiped = true;
            }
        }

        let mut raw = [0xAAu8; 16];
        let mut wiped = false;
        {
            let guard = xcr_csprng::Zeroizing::new(DropSpy {
                buf: &mut raw,
                wiped: &mut wiped,
            });
            assert_eq!(format!("{guard:?}"), "[REDACTED]");
        }
        assert!(wiped);
        assert_eq!(raw, [0u8; 16]);

        // Exercise Drop paths of all three canonical types directly.
        {
            let mut b = ZeroizingBytes::from_vec(vec![0x5Au8; 64]);
            b.zeroize();
            assert!(b.is_empty());
        }
        {
            let mut s = ZeroizingString::from("ephemeral-secret");
            s.zeroize();
            assert!(s.is_empty());
        }
        {
            let mut i = SecretInputBuf::from_secret_str("typed-secret", 64);
            i.zeroize();
            assert!(i.is_empty());
        }
    }

    #[test]
    fn read_line_unbuffered_handles_lf_crlf_eof_and_cap() {
        let mut cur = Cursor::new(b"first-secret\r\nsecond-secret\nthird-no-newline".as_slice());
        assert_eq!(
            read_line_unbuffered(&mut cur, 128)
                .unwrap()
                .unwrap()
                .into_zeroizing_string()
                .unwrap()
                .as_str(),
            "first-secret"
        );
        assert_eq!(
            read_line_unbuffered(&mut cur, 128)
                .unwrap()
                .unwrap()
                .into_zeroizing_string()
                .unwrap()
                .as_str(),
            "second-secret"
        );
        assert_eq!(
            read_line_unbuffered(&mut cur, 128)
                .unwrap()
                .unwrap()
                .into_zeroizing_string()
                .unwrap()
                .as_str(),
            "third-no-newline"
        );
        assert!(read_line_unbuffered(&mut cur, 128).unwrap().is_none());

        let mut huge = Cursor::new(b"0123456789abcdef\n".as_slice());
        let err = read_line_unbuffered(&mut huge, 8).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
