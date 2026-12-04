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

//! Files kept encrypted under the wallet's master seed: ChaCha20-Poly1305 with a key derived
//! for one kind of file, so a file of one kind never opens as another.

use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::domain_hash;
use zeroize::Zeroize;

/// One kind of sealed file.
pub(crate) struct Kind {
    /// The first eight bytes of the file, also bound into the encryption.
    pub magic: [u8; 8],
    pub key_domain: &'static str,
    pub nonce_domain: &'static str,
}

/// Encrypts `data`. The nonce is derived from the key and the contents, so equal contents give
/// equal files and a nonce is never used for two different plaintexts.
pub(crate) fn seal(kind: &Kind, master_seed: &[u8; 32], mut data: Vec<u8>) -> Vec<u8> {
    let mut key = domain_hash(kind.key_domain, &[master_seed]).0;
    let nonce_hash = domain_hash(kind.nonce_domain, &[&key, &data]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_hash[..12]);
    let tag = seal_in_place(&key, &nonce, &kind.magic, &mut data);
    key.zeroize();
    let mut out = Vec::with_capacity(8 + 12 + data.len() + 16);
    out.extend_from_slice(&kind.magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&data);
    out.extend_from_slice(&tag);
    data.zeroize();
    out
}

/// Decrypts a file made by [`seal`]. `None` if it is another kind of file, is damaged, or
/// belongs to another wallet.
pub(crate) fn open(kind: &Kind, master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 8 + 12 + 16 || raw[..8] != kind.magic {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().expect("12 bytes");
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().expect("16 bytes");
    let mut data = raw[20..raw.len() - 16].to_vec();
    let mut key = domain_hash(kind.key_domain, &[master_seed]).0;
    let ok = open_in_place(&key, &nonce, &kind.magic, &mut data, &tag);
    key.zeroize();
    if !ok {
        data.zeroize();
        return None;
    }
    Some(data)
}

/// Replaces the file at `path` in one step, so a crash cannot leave half a file.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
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
