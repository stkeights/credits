// SPDX-License-Identifier: Apache-2.0

//! Getting a wallet back from a damaged backup, on the device only: a metal plate read group
//! by group ([`plate`]), and a 24-word phrase with words missing or half legible ([`phrase`],
//! searched in the background by [`search`]). What these find goes into the normal restore
//! (password and all); nothing here is saved or sent.

pub mod phrase;
pub mod plate;
pub mod search;

/// Overwrites a `String`'s heap buffer with zeros in safe Rust before dropping it.
pub fn scrub(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

#[cfg(test)]
mod tests;
