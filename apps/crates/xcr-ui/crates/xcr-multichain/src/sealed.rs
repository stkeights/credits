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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Files kept encrypted under the wallet's master seed: ChaCha20-Poly1305 with a key derived
//! for one kind of file, so a file of one kind never opens as another.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Zero L1 fork impact, but changing this AEAD envelope layout, domain-separated key/nonce
//! derivation, or magic AAD strands users' encrypted multichain history and state files.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::io;
use std::path::Path;

use xcr_crypto::multichain_hd::{SealedRecordKind, open_multichain_record, seal_multichain_record};
use zeroize::Zeroize;

/// One kind of sealed file.
pub(crate) type Kind = SealedRecordKind;

/// Encrypts `data`. The nonce is derived from the key and the contents, so equal contents give
/// equal files and a nonce is never used for two different plaintexts.
pub(crate) fn seal(kind: &Kind, master_seed: &[u8; 32], mut data: Vec<u8>) -> Vec<u8> {
    let out = seal_multichain_record(kind, master_seed, &data);
    data.zeroize();
    out
}

/// Decrypts a file made by [`seal`]. `None` if it is another kind of file, is damaged, or
/// belongs to another wallet.
pub(crate) fn open(kind: &Kind, master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    open_multichain_record(kind, master_seed, raw)
}

/// Replaces the file at `path` crash-safely with owner-only permissions: ensures the parent
/// directory is restricted to the current OS user (`xcr_secrets::ensure_owner_only_dir`) and
/// writes via a random sibling temporary file + `fsync` + durable atomic rename
/// (`xcr_secrets::write_owner_only_file`), eliminating predictable `.tmp` races and world-readable
/// exposure windows.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        xcr_secrets::ensure_owner_only_dir(parent)?;
    }
    xcr_secrets::write_owner_only_file(path, bytes)
}

/// Appends `text` with a two-byte length, cut at a character boundary at `max` bytes.
pub(crate) fn put_text(out: &mut Vec<u8>, text: &str, max: usize) {
    let mut end = text.len().min(max).min(u16::MAX as usize);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&(end as u16).to_le_bytes());
    out.extend_from_slice(&text.as_bytes()[..end]);
}

/// Reads the fields [`put_text`] and the `to_le_bytes` family wrote.
pub(crate) struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
    /// Text longer than this is refused, so a damaged file cannot ask for unbounded memory.
    pub max_text: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], max_text: usize) -> Self {
        Self {
            data,
            pos: 0,
            max_text,
        }
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }

    pub fn text(&mut self) -> Option<String> {
        let len = u16::from_le_bytes(self.take(2)?.try_into().ok()?) as usize;
        if len > self.max_text {
            return None;
        }
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }

    pub fn at_end(&self) -> bool {
        self.pos == self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn write_atomic_creates_owner_only_file_and_ignores_predictable_dot_tmp() {
        let dir = std::env::temp_dir().join(format!("xcr-mc-sealed-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("state.sealed");

        // Pre-seed a predictable `<target>.tmp` decoy after creating dir to prove write_atomic
        // uses randomized temp paths and never touches `<target>.tmp`.
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let predictable_tmp = dir.join("state.sealed.tmp");
        fs::write(&predictable_tmp, b"decoy").unwrap();

        write_atomic(&target, b"first-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first-version");
        assert!(xcr_secrets::is_owner_only(&target));
        assert_eq!(fs::read(&predictable_tmp).unwrap(), b"decoy");

        write_atomic(&target, b"second-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second-version");
        assert!(xcr_secrets::is_owner_only(&target));

        let _ = fs::remove_dir_all(&dir);
    }
}
