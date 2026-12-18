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

//! In-memory launch-key derivation from the operator's remembered passphrase (`--from-phrase`),
//! byte-for-byte compatible with `xcr-operator-keys` (`launch-key`) without writing any wallet
//! file to disk.
//!
//! Derivation matches `xcr-operator-keys/src/{phrase.rs, sha512.rs, derive.rs}`:
//! 1. Canonicalize & validate the phrase (`accepted_phrase`).
//! 2. Hash UTF-8 bytes with FIPS 180-4 SHA-512 (64 raw bytes).
//! 3. Stretch with Argon2id (`64 MiB`, `t = 3`, `p = 1`) and `ROOT_SALT = b"XCR.KEYS.V1"`.
//! 4. Derive `base = domain_hash("XCR.KEYS.CLASSICAL.V1", &[&root]).0`.
//! 5. Search `counter in 0u64..(1 << 20)` for the first
//!    `domain_hash("XCR.KEYS.CANDIDATE.V1", &[&base, &counter.to_le_bytes()]).0` satisfying
//!    `xcr_sdk::is_current_seed`.

use xcr_crypto::{Argon2Params, argon2id, domain_hash};
use xcr_sdk::{ZeroizingPassphrase, ZeroizingSeed, is_current_seed, wipe_bytes, wipe_vec};

/// Production Argon2id parameters matching `xcr-operator-keys::derive::PHRASE_KDF`.
pub const OPERATOR_PHRASE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

const ROOT_SALT: &[u8] = b"XCR.KEYS.V1";
const CLASSICAL_DOMAIN: &str = "XCR.KEYS.CLASSICAL.V1";
const CANDIDATE_DOMAIN: &str = "XCR.KEYS.CANDIDATE.V1";

struct ZeroizingByteVec(Vec<u8>);

impl Drop for ZeroizingByteVec {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

fn is_combining_or_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
            | 0xFEFF
    )
}

/// Canonicalizes and validates an operator passphrase identically to `xcr-operator-keys`.
pub fn accepted_phrase(raw: &str) -> Result<ZeroizingPassphrase, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("type the phrase you will remember");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_combining_or_hidden(c))
    {
        return Err(
            "the phrase cannot contain control, hidden, or decomposed combining characters",
        );
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = ZeroizingPassphrase::new(words.join(" "));
    let char_count = normalized.as_str().chars().count();
    let made_up_word = words.len() == 1 && char_count >= 20;
    let several_words = words.len() >= 4 && char_count >= 16;
    if !made_up_word && !several_words {
        return Err(
            "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
        );
    }

    let mut distinct_chars = ZeroizingByteVec(Vec::new());
    for ch in normalized
        .as_str()
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
    {
        let encoded = (ch as u32).to_le_bytes();
        if !distinct_chars
            .0
            .as_chunks::<4>()
            .0
            .iter()
            .any(|c| c == &encoded)
        {
            distinct_chars.0.extend_from_slice(&encoded);
        }
    }
    let distinct_char_count = distinct_chars.0.len() / 4;
    drop(distinct_chars);
    if distinct_char_count < 6 {
        return Err("that phrase repeats the same few characters and is too easy to guess");
    }

    if words.len() > 1 {
        if words.len() < 4 || words.iter().filter(|w| w.chars().count() >= 3).count() < 4 {
            return Err(
                "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
            );
        }
        let mut distinct_words: Vec<ZeroizingPassphrase> = Vec::new();
        for w in &words {
            let lower = ZeroizingPassphrase::new(w.to_lowercase());
            if !distinct_words.iter().any(|seen| seen == &lower) {
                distinct_words.push(lower);
            }
        }
        let distinct_word_count = distinct_words.len();
        drop(distinct_words);
        if distinct_word_count < 4 {
            return Err("choose at least four distinct words rather than repeating words");
        }
    }

    Ok(normalized)
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// FIPS 180-4 SHA-512, matching `xcr-operator-keys/src/sha512.rs`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut state: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut block = [0u8; 128];
    let mut offset = 0usize;
    for &byte in data {
        block[offset] = byte;
        offset += 1;
        if offset == 128 {
            sha512_compress(&mut state, &block);
            offset = 0;
        }
    }
    block[offset] = 0x80;
    offset += 1;
    if offset > 112 {
        block[offset..].fill(0);
        sha512_compress(&mut state, &block);
        block = [0u8; 128];
    } else {
        block[offset..].fill(0);
    }
    let bits = (data.len() as u128) * 8;
    block[112..].copy_from_slice(&bits.to_be_bytes());
    sha512_compress(&mut state, &block);

    let mut out = [0u8; 64];
    for (i, word) in state.iter_mut().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        *word = std::hint::black_box(0);
    }
    wipe_bytes(&mut block);
    out
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
    for word in &mut w {
        *word = std::hint::black_box(0);
    }
}

/// Derives the launch release-signing seed in memory from the operator's phrase at the
/// production KDF cost (`64 MiB`, `t = 3`, `p = 1`, `ROOT_SALT = b"XCR.KEYS.V1"`).
///
/// Produces the exact classical and post-quantum keys printed by `xcr-operator-keys launch-key`,
/// without ever writing a wallet file to disk.
pub fn derive_launch_signing_seed(raw: &str) -> Result<ZeroizingSeed, &'static str> {
    derive_launch_signing_seed_with(raw, OPERATOR_PHRASE_KDF)
}

/// Same as [`derive_launch_signing_seed`] with an explicit Argon2id cost (for tests).
pub fn derive_launch_signing_seed_with(
    raw: &str,
    cost: Argon2Params,
) -> Result<ZeroizingSeed, &'static str> {
    let phrase = accepted_phrase(raw)?;
    let mut password = sha512(phrase.as_str().as_bytes());
    let mut root = argon2id::<64>(cost, &password, ROOT_SALT)
        .unwrap_or_else(|e| panic!("operator phrase KDF failed with fixed parameters: {e}"));
    wipe_bytes(&mut password);
    let mut base = domain_hash(CLASSICAL_DOMAIN, &[&root]).0;
    wipe_bytes(&mut root);
    for counter in 0u64..(1 << 20) {
        let mut candidate = domain_hash(CANDIDATE_DOMAIN, &[&base, &counter.to_le_bytes()]).0;
        if is_current_seed(&candidate) {
            let seed = ZeroizingSeed::new(candidate);
            wipe_bytes(&mut candidate);
            wipe_bytes(&mut base);
            return Ok(seed);
        }
        wipe_bytes(&mut candidate);
    }
    wipe_bytes(&mut base);
    Err("could not derive a version-marked launch signing seed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::ReleaseAuthority;

    const FAST: Argon2Params = Argon2Params {
        m_kib: 32,
        t: 1,
        p: 1,
    };

    #[test]
    fn sha512_matches_fips_180_4_vector() {
        let digest = sha512(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn launch_phrase_derives_identical_classical_and_quantum_safe_keys_to_xcr_operator_keys() {
        // Exact reference derivation from `xcr-operator-keys/src/derive.rs` (`derive_classical_with`)
        // followed by `ReleaseAuthority::single_signer(seed.as_bytes())` (`xcr-operator-keys/src/lib.rs`).
        let phrase = "correct horse battery staple";
        let seed = derive_launch_signing_seed_with(phrase, FAST).unwrap();
        assert!(is_current_seed(seed.as_bytes()));

        // Whitespace normalization matches `xcr-operator-keys/src/phrase.rs`.
        let seed_ws =
            derive_launch_signing_seed_with("  correct   horse\u{00a0}battery  staple  ", FAST)
                .unwrap();
        assert_eq!(seed.as_bytes(), seed_ws.as_bytes());

        // Independently recompute `xcr-operator-keys` launch-key reference step-by-step:
        let pw = sha512(phrase.as_bytes());
        let root = argon2id::<64>(FAST, &pw, b"XCR.KEYS.V1").unwrap();
        let base = domain_hash("XCR.KEYS.CLASSICAL.V1", &[&root]).0;
        let expected_seed = (0u64..(1 << 20))
            .map(|c| domain_hash("XCR.KEYS.CANDIDATE.V1", &[&base, &c.to_le_bytes()]).0)
            .find(|cand| is_current_seed(cand))
            .unwrap();
        assert_eq!(seed.as_bytes(), &expected_seed);

        let derived_auth = ReleaseAuthority::single_signer(seed.as_bytes());
        let expected_auth = ReleaseAuthority::single_signer(&expected_seed);
        assert_eq!(
            derived_auth.classical_pubkey_hex(),
            expected_auth.classical_pubkey_hex()
        );
        assert_eq!(
            derived_auth.authority_key_hex(),
            expected_auth.authority_key_hex()
        );
        assert_eq!(derived_auth, expected_auth);

        // Verify that in-memory signing with the derived seed produces manifests that verify under
        // `expected_auth` without writing any wallet file to disk.
        let dir = std::env::temp_dir().join(format!("xcr_phrase_sign_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin_path = dir.join("app.bin");
        let bin_bytes = vec![0x42u8; 8192];
        std::fs::write(&bin_path, &bin_bytes).unwrap();

        let (pk_hex, desktop_txt) = crate::cli_release_sign_manifest_with_seed(
            seed.as_bytes(),
            &bin_path,
            &crate::ReleaseDetails {
                version: "0.5.9.test",
                build_number: 500,
                download_url: "https://releases.example/app.bin",
                notes: "from-phrase test",
                protocol: xcr_sdk::ReleaseProtocol {
                    protocol_version: 1,
                    required_by_epoch: None,
                },
                artifacts: &[],
            },
            None,
        )
        .unwrap();
        assert_eq!(pk_hex, expected_auth.classical_pubkey_hex());
        let parsed_desktop =
            xcr_sdk::DesktopUpdateManifest::from_manifest_text(&desktop_txt).unwrap();
        assert!(parsed_desktop.verify_downloaded_binary(&expected_auth, &bin_bytes));

        let node_summary = crate::node_update_cli::cli_node_release_sign_with_seed(
            seed.as_bytes(),
            &bin_path,
            "linux-x86_64",
            "0.5.9.test",
            500,
            1,
            None,
            1_440,
            "https://releases.example/node",
            "node from-phrase test",
        )
        .unwrap();
        assert_eq!(
            node_summary.classical_pubkey_hex,
            expected_auth.classical_pubkey_hex()
        );
        assert_eq!(
            node_summary.authority_key_hex,
            expected_auth.authority_key_hex()
        );
        assert!(node_summary.manifest.verify_signatures(&expected_auth));

        let archive_txt = crate::cli_release_archives_sign_with_seed(
            seed.as_bytes(),
            "v0.5.9",
            "beta",
            &[("linux-x86_64", bin_path.as_path())],
            None,
        )
        .unwrap();
        let parsed_arch =
            xcr_sdk::ReleaseArchiveManifest::from_manifest_text(&archive_txt).unwrap();
        assert!(parsed_arch.verify(&expected_auth));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
