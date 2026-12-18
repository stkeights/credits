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

//! Watch-only & treasury audit descriptors (`xcrwatch1:...` URI and `XCRWCH01` file format).
//!
//! Pairs an `Account` address and 33-byte public key with the 128-byte [`StealthViewKey`]
//! (`X25519` + `ML-KEM-768` scanning keys + 32-byte hybrid spend-key commitment). Contains
//! **zero** spending secret material: an auditor, accounting server, or online treasury dashboard
//! holding a [`WatchOnlyDescriptor`] can verify `Account` balances, scan incoming private stealth
//! outputs, and decrypt end-to-end encrypted payment memos, while remaining mathematically unable
//! to sign `Account` transfers or claim stealth outputs.

use core::fmt;
use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::{
    PublicKey, STEALTH_VIEW_KEY_BYTES, SignatureScheme, StealthMetaAddress, StealthOutput,
    StealthViewKey, ct_eq_slice, domain_hash, open_legacy_stealth_memo_v1, open_stealth_memo,
};
use xcr_primitives::{Address, Amount, Hash32};

use crate::hex::{hex_decode, hex_encode};

/// Canonical URI prefix for Credits watch-only & treasury audit descriptors.
pub const WATCH_ONLY_URI_PREFIX: &str = "xcrwatch1:";

/// File magic header for persisted watch-only descriptor files (`8` bytes).
pub const WATCH_ONLY_FILE_MAGIC: [u8; 8] = *b"XCRWCH01";

/// Wire version of the canonical `xcrwatch1:` payload.
pub const WATCH_ONLY_URI_VERSION: u8 = 1;

/// Domain tag used to compute the 4-byte `xcrwatch1:` URI integrity checksum.
pub const WATCH_ONLY_CHECKSUM_TAG: &str = "XCR.WATCH_ONLY.URI.V1";

/// Maximum UTF-8 byte length of an optional handle hint carried in a [`WatchOnlyDescriptor`].
pub const MAX_WATCH_HANDLE_BYTES: usize = 40;

const FIXED_HEADER_LEN: usize = 1 + 32 + 33 + STEALTH_VIEW_KEY_BYTES + 1; // 195 bytes
const CHECKSUM_LEN: usize = 4;
const MIN_PAYLOAD_LEN: usize = FIXED_HEADER_LEN + CHECKSUM_LEN; // 199 bytes
const MAX_PAYLOAD_LEN: usize = MIN_PAYLOAD_LEN + MAX_WATCH_HANDLE_BYTES; // 239 bytes
const MAX_WATCH_FILE_BYTES: u64 = 16 * 1024;

/// Announced V2 stealth output tuple `(one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext)`.
pub type AnnouncedStealthRecord = (Address, Amount, [u8; 32], u8, Vec<u8>, Vec<u8>);

/// Incoming private payment discovered and decrypted by a [`WatchOnlyDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedStealthReceipt {
    pub one_time_address: Address,
    pub amount: Amount,
    pub view_tag: u8,
    pub stealth_tweak: [u8; 32],
    pub memo: Option<String>,
}

/// Non-spending watch-only & treasury audit descriptor for a Credits `Account` and its private
/// stealth receiving address.
#[derive(Clone)]
pub struct WatchOnlyDescriptor {
    pub account_address: Address,
    pub account_pubkey: PublicKey,
    pub stealth_view_key: StealthViewKey,
    pub handle_hint: Option<String>,
}

impl fmt::Debug for WatchOnlyDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchOnlyDescriptor")
            .field("account_address", &self.account_address)
            .field("account_pubkey", &self.account_pubkey)
            .field(
                "stealth_short_code",
                &self.stealth_view_key.meta_address().short_code(),
            )
            .field("handle_hint", &self.handle_hint)
            .finish()
    }
}

impl PartialEq for WatchOnlyDescriptor {
    fn eq(&self, other: &Self) -> bool {
        let mut lhs_vk = self.stealth_view_key.to_bytes();
        let mut rhs_vk = other.stealth_view_key.to_bytes();
        let vk_eq = ct_eq_slice(&lhs_vk, &rhs_vk);
        xcr_secrets::wipe_bytes(&mut lhs_vk);
        xcr_secrets::wipe_bytes(&mut rhs_vk);
        self.account_address == other.account_address
            && self.account_pubkey == other.account_pubkey
            && self.handle_hint == other.handle_hint
            && vk_eq
    }
}

impl Eq for WatchOnlyDescriptor {}

fn encode_public_key_33(pubkey: &PublicKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = pubkey.scheme as u8;
    out[1..33].copy_from_slice(pubkey.merkle_root.as_bytes());
    out
}

fn decode_public_key_33(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

fn normalize_handle_hint(hint: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = hint else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err("watch-only handle hint must not contain control characters");
    }
    let lowered = trimmed.to_lowercase();
    if lowered.len() > MAX_WATCH_HANDLE_BYTES {
        return Err("watch-only handle hint exceeds 40 UTF-8 bytes");
    }
    Ok(Some(lowered))
}

fn sanitize_handle_hint_lossy(hint: Option<&str>) -> Option<String> {
    let trimmed = hint?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .to_lowercase();
    let trimmed_clean = cleaned.trim();
    if trimmed_clean.is_empty() {
        return None;
    }
    let mut end = trimmed_clean.len().min(MAX_WATCH_HANDLE_BYTES);
    while end > 0 && !trimmed_clean.is_char_boundary(end) {
        end -= 1;
    }
    (end > 0).then(|| trimmed_clean[..end].to_owned())
}

impl WatchOnlyDescriptor {
    /// Derives a watch-only descriptor from a 32-byte wallet seed (or network-scoped keys seed),
    /// matching [`crate::wallet_keys::account_keypair`] and [`crate::wallet_keys::stealth_keypair`]
    /// (`STEALTH_KEY_TAG = "XCR.WALLET.STEALTH_KEY.V1"`) 100% while retaining zero spending keys.
    pub fn from_master_seed(master_seed: &[u8; 32], handle_hint: Option<&str>) -> Self {
        let account_kp = crate::wallet_keys::account_keypair(master_seed);
        let account_address = account_kp.address();
        let account_pubkey = account_kp.public_key();
        let stealth_view_key = crate::wallet_keys::stealth_view_key(master_seed);
        Self {
            account_address,
            account_pubkey,
            stealth_view_key,
            handle_hint: sanitize_handle_hint_lossy(handle_hint),
        }
    }

    /// Returns the public [`StealthMetaAddress`] scanned by this descriptor.
    #[inline]
    pub fn stealth_meta_address(&self) -> StealthMetaAddress {
        self.stealth_view_key.meta_address()
    }

    /// Returns the content-addressed `xcrsid1_...` short code for the watched stealth address.
    #[inline]
    pub fn stealth_short_code(&self) -> String {
        self.stealth_view_key.meta_address().short_code()
    }

    /// Returns the canonical 33-byte `[scheme || merkle_root]` encoding of `account_pubkey`.
    #[inline]
    pub fn account_pubkey_bytes(&self) -> [u8; 33] {
        encode_public_key_33(&self.account_pubkey)
    }

    /// Encodes this descriptor into the canonical `xcrwatch1:<hex>` URI wire format:
    /// `version(1) || account_address(32) || account_pubkey(33) || stealth_view_key(128) || handle_len(1) || handle_utf8(0..=40) || checksum(4)`.
    pub fn encode_uri(&self) -> String {
        let handle_norm = sanitize_handle_hint_lossy(self.handle_hint.as_deref());
        let handle_bytes = handle_norm.as_deref().map_or(&[][..], str::as_bytes);
        debug_assert!(handle_bytes.len() <= MAX_WATCH_HANDLE_BYTES);

        let mut payload = Vec::with_capacity(MIN_PAYLOAD_LEN + handle_bytes.len());
        payload.push(WATCH_ONLY_URI_VERSION);
        payload.extend_from_slice(self.account_address.as_bytes());
        payload.extend_from_slice(&encode_public_key_33(&self.account_pubkey));

        let mut vk_bytes = self.stealth_view_key.to_bytes();
        payload.extend_from_slice(&vk_bytes);
        xcr_secrets::wipe_bytes(&mut vk_bytes);

        payload.push(handle_bytes.len() as u8);
        payload.extend_from_slice(handle_bytes);

        let checksum = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&payload]).0;
        payload.extend_from_slice(&checksum[..CHECKSUM_LEN]);

        let uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&payload));
        xcr_secrets::wipe_vec(&mut payload);
        uri
    }

    /// Decodes and validates a canonical `xcrwatch1:<hex>` URI, verifying prefix, hex, version,
    /// `account_pubkey.to_address() == account_address`, `StealthViewKey`, UTF-8 handle bounds,
    /// and constant-time 4-byte domain checksum.
    pub fn decode_uri(uri: &str) -> Result<Self, &'static str> {
        let trimmed = uri.trim();
        let hex_part = trimmed
            .strip_prefix(WATCH_ONLY_URI_PREFIX)
            .ok_or("missing xcrwatch1: descriptor URI prefix")?;
        if hex_part.len() < MIN_PAYLOAD_LEN * 2 || hex_part.len() > MAX_PAYLOAD_LEN * 2 {
            return Err("invalid xcrwatch1: descriptor payload length");
        }
        let mut raw = hex_decode(hex_part).ok_or("invalid hexadecimal in xcrwatch1: URI")?;
        let res = (|| -> Result<Self, &'static str> {
            if raw.len() < MIN_PAYLOAD_LEN || raw.len() > MAX_PAYLOAD_LEN {
                return Err("invalid xcrwatch1: descriptor byte length");
            }
            let split_at = raw.len() - CHECKSUM_LEN;
            let expected_chk = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&raw[..split_at]]).0;
            if !ct_eq_slice(&raw[split_at..], &expected_chk[..CHECKSUM_LEN]) {
                return Err("xcrwatch1: descriptor checksum mismatch");
            }
            if raw[0] != WATCH_ONLY_URI_VERSION {
                return Err("unsupported xcrwatch1: descriptor version");
            }

            let handle_len = raw[194] as usize;
            if handle_len > MAX_WATCH_HANDLE_BYTES {
                return Err("xcrwatch1: handle_len exceeds 40-byte maximum");
            }
            if FIXED_HEADER_LEN + handle_len != split_at {
                return Err("xcrwatch1: payload length does not match handle_len");
            }

            let mut addr_bytes = [0u8; 32];
            addr_bytes.copy_from_slice(&raw[1..33]);
            let account_address = Address::from_bytes(addr_bytes);

            let account_pubkey = decode_public_key_33(&raw[33..66])
                .ok_or("invalid 33-byte account PublicKey in xcrwatch1: URI")?;
            if account_pubkey.to_address() != account_address {
                return Err("xcrwatch1: account_pubkey does not match account_address");
            }

            let stealth_view_key = StealthViewKey::from_bytes(&raw[66..194])
                .ok_or("invalid 128-byte StealthViewKey in xcrwatch1: URI")?;

            let handle_hint = if handle_len == 0 {
                None
            } else {
                let handle_str = std::str::from_utf8(&raw[195..195 + handle_len])
                    .map_err(|_| "invalid UTF-8 handle hint in xcrwatch1: URI")?;
                if handle_str != handle_str.trim()
                    || handle_str.chars().any(char::is_control)
                    || handle_str != handle_str.to_lowercase()
                {
                    return Err("xcrwatch1: handle hint must be trimmed lowercase UTF-8");
                }
                normalize_handle_hint(Some(handle_str))?
            };

            Ok(Self {
                account_address,
                account_pubkey,
                stealth_view_key,
                handle_hint,
            })
        })();
        xcr_secrets::wipe_vec(&mut raw);
        res
    }

    /// Persists this descriptor to `path` with owner-only OS permissions (`0600` on Unix,
    /// protected owner ACL on Windows) using the `XCRWCH01` magic header and checksummed URI line.
    pub fn save_watch_file(&self, path: &Path) -> io::Result<()> {
        let uri = self.encode_uri();
        let mut bytes = Vec::with_capacity(WATCH_ONLY_FILE_MAGIC.len() + 2 + uri.len());
        bytes.extend_from_slice(&WATCH_ONLY_FILE_MAGIC);
        bytes.push(b'\n');
        bytes.extend_from_slice(uri.as_bytes());
        bytes.push(b'\n');
        let res = crate::owner_only::write_owner_only_file(path, &bytes);
        xcr_secrets::wipe_vec(&mut bytes);
        res
    }

    /// Loads and verifies a persisted `XCRWCH01` watch-only descriptor file, refusing any file
    /// with a wrong magic header, malformed payload, or invalid checksum.
    pub fn load_watch_file(path: &Path) -> io::Result<Self> {
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_WATCH_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "watch-only descriptor file exceeds 16 KiB size bound",
            ));
        }
        let mut raw = fs::read(path)?;
        let res = (|| -> io::Result<Self> {
            if raw.len() < WATCH_ONLY_FILE_MAGIC.len()
                || raw[..WATCH_ONLY_FILE_MAGIC.len()] != WATCH_ONLY_FILE_MAGIC
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid watch-only file header (expected XCRWCH01)",
                ));
            }
            let text = std::str::from_utf8(&raw[WATCH_ONLY_FILE_MAGIC.len()..]).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "watch-only file body is not valid UTF-8",
                )
            })?;
            let uri_line = text.trim();
            if uri_line.is_empty() || uri_line.lines().count() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "watch-only file must contain exactly one xcrwatch1: descriptor line",
                ));
            }
            Self::decode_uri(uri_line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })();
        xcr_secrets::wipe_vec(&mut raw);
        res
    }

    /// Scans announced V2 stealth outputs `(one_time_address, amount, ephemeral_pub, view_tag,
    /// encrypted_memo, kem_ciphertext)` using only [`StealthViewKey::scan_and_open_with_memo_key`]
    /// and decrypts any attached payment memo via [`xcr_crypto::open_stealth_memo`].
    pub fn scan_watched_outputs(
        &self,
        announced: &[AnnouncedStealthRecord],
    ) -> Vec<WatchedStealthReceipt> {
        let mut hits = Vec::new();
        for (one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext) in
            announced
        {
            let candidate = StealthOutput {
                ephemeral_pub: *ephemeral_pub,
                kem_ciphertext: kem_ciphertext.clone(),
                view_tag: *view_tag,
                one_time_address: *one_time_address,
            };
            if let Some((stealth_tweak, mut memo_key)) = self
                .stealth_view_key
                .scan_and_open_with_memo_key(&candidate)
            {
                let memo = open_stealth_memo(&memo_key, encrypted_memo)
                    .or_else(|| open_legacy_stealth_memo_v1(&memo_key, encrypted_memo));
                xcr_secrets::wipe_bytes(&mut memo_key);
                hits.push(WatchedStealthReceipt {
                    one_time_address: *one_time_address,
                    amount: *amount,
                    view_tag: *view_tag,
                    stealth_tweak,
                    memo,
                });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{
        derive_stealth_output_with_memo_key, seal_stealth_memo, verify_stealth_claim,
    };

    #[test]
    fn uri_roundtrip_with_and_without_handle_matches_exact_wire_layout() {
        let seed = [0x37u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&seed, Some("  @Treasury.XCR  "));
        assert_eq!(desc.handle_hint.as_deref(), Some("@treasury.xcr"));
        assert_eq!(
            desc.account_address,
            crate::account_keypair(&seed).address()
        );
        assert_eq!(
            desc.stealth_meta_address(),
            crate::stealth_keypair(&seed).meta_address()
        );

        let uri = desc.encode_uri();
        assert!(uri.starts_with(WATCH_ONLY_URI_PREFIX));

        let hex_body = uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap();
        let raw = hex_decode(hex_body).unwrap();
        // 1 (ver) + 32 (addr) + 33 (pubkey) + 128 (view_key) + 1 (hlen) + 13 ("@treasury.xcr") + 4 (chk) = 212 bytes
        assert_eq!(raw.len(), 212);
        assert_eq!(raw[0], 1);
        assert_eq!(&raw[1..33], desc.account_address.as_bytes());
        assert_eq!(raw[33], desc.account_pubkey.scheme as u8);
        assert_eq!(&raw[34..66], desc.account_pubkey.merkle_root.as_bytes());
        assert_eq!(&raw[66..194], &desc.stealth_view_key.to_bytes());
        assert_eq!(raw[194], 13);
        assert_eq!(&raw[195..208], b"@treasury.xcr");
        let expected_chk = domain_hash("XCR.WATCH_ONLY.URI.V1", &[&raw[..208]]).0;
        assert_eq!(&raw[208..212], &expected_chk[..4]);

        let decoded = WatchOnlyDescriptor::decode_uri(&uri).expect("valid URI decodes");
        assert_eq!(decoded, desc);

        // Empty / None handle roundtrip:
        let no_handle = WatchOnlyDescriptor::from_master_seed(&seed, None);
        let uri_no_handle = no_handle.encode_uri();
        let decoded_no_handle = WatchOnlyDescriptor::decode_uri(&uri_no_handle).unwrap();
        assert_eq!(decoded_no_handle.handle_hint, None);
        assert_eq!(decoded_no_handle, no_handle);
    }

    #[test]
    fn checksum_tamper_and_mismatched_pubkey_are_rejected() {
        let seed = [0x51u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&seed, Some("@audit.xcr"));
        let uri = desc.encode_uri();
        let mut raw = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();

        // 1. Flip a bit in the payload without updating checksum:
        let mut tampered_payload = raw.clone();
        tampered_payload[10] ^= 0x01;
        let bad_uri1 = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&tampered_payload));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_uri1),
            Err("xcrwatch1: descriptor checksum mismatch")
        );

        // 2. Flip a bit in the 4-byte checksum itself:
        let last = raw.len() - 1;
        raw[last] ^= 0x80;
        let bad_uri2 = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&raw));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_uri2),
            Err("xcrwatch1: descriptor checksum mismatch")
        );

        // 3. Re-checksummed payload with mismatched account_address != account_pubkey.to_address():
        let mut forged = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        let split = forged.len() - 4;
        forged[1] ^= 0xff; // corrupt account_address
        let chk = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&forged[..split]]).0;
        forged[split..].copy_from_slice(&chk[..4]);
        let forged_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&forged));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&forged_uri),
            Err("xcrwatch1: account_pubkey does not match account_address")
        );

        // 4. Re-checksummed payload with unsupported version:
        let mut bad_ver = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        bad_ver[0] = 2;
        let chk_ver = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&bad_ver[..split]]).0;
        bad_ver[split..].copy_from_slice(&chk_ver[..4]);
        let bad_ver_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&bad_ver));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_ver_uri),
            Err("unsupported xcrwatch1: descriptor version")
        );
    }

    #[test]
    fn watch_file_save_load_and_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_watch_only_test_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let watch_path = dir.join("treasury.watch");

        let desc = WatchOnlyDescriptor::from_master_seed(&[0x99u8; 32], Some("@dao.xcr"));
        desc.save_watch_file(&watch_path).unwrap();
        assert!(crate::owner_only::is_owner_only(&watch_path));

        let loaded = WatchOnlyDescriptor::load_watch_file(&watch_path).unwrap();
        assert_eq!(loaded, desc);

        // Corrupt the checksum at the end of the file and ensure load_watch_file refuses it:
        let mut text = fs::read_to_string(&watch_path).unwrap();
        let replace_char = if text.trim_end().ends_with('a') {
            'b'
        } else {
            'a'
        };
        let trimmed_len = text.trim_end().len();
        text.replace_range(trimmed_len - 1..trimmed_len, &replace_char.to_string());
        fs::write(&watch_path, text.as_bytes()).unwrap();
        assert!(WatchOnlyDescriptor::load_watch_file(&watch_path).is_err());

        // Wrong magic header is refused:
        fs::write(&watch_path, format!("BADMAGIC\n{}\n", desc.encode_uri())).unwrap();
        assert!(WatchOnlyDescriptor::load_watch_file(&watch_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_spend_capability_and_stealth_scan_with_memo_decryption() {
        let treasury_seed = [0x42u8; 32];
        let bystander_seed = [0x7bu8; 32];

        let desc = WatchOnlyDescriptor::from_master_seed(&treasury_seed, Some("@foundation.xcr"));
        let full_stealth_kp = crate::stealth_keypair(&treasury_seed);
        let bystander_meta = crate::stealth_keypair(&bystander_seed).meta_address();

        // Descriptor carries zero master seed bytes and zero hybrid spend secret bytes:
        let raw_uri_bytes = hex_decode(
            desc.encode_uri()
                .strip_prefix(WATCH_ONLY_URI_PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert!(
            !raw_uri_bytes
                .windows(32)
                .any(|w| w == treasury_seed.as_slice()),
            "descriptor must never embed master_seed"
        );
        let account_secret = crate::account_secret(&treasury_seed);
        assert!(
            !raw_uri_bytes
                .windows(32)
                .any(|w| w == account_secret.as_slice()),
            "descriptor must never embed Account signing secret"
        );

        // Sender creates two payments to treasury (one with memo, one empty) and one to bystander:
        let (out1, tweak1, memo_key1) =
            derive_stealth_output_with_memo_key(&desc.stealth_meta_address(), &[0x11; 32]).unwrap();
        let enc_memo1 = seal_stealth_memo(&memo_key1, "Q4 Audit Grant #104");

        let (out2, tweak2, _memo_key2) =
            derive_stealth_output_with_memo_key(&desc.stealth_meta_address(), &[0x22; 32]).unwrap();

        let (out_other, _, memo_key_other) =
            derive_stealth_output_with_memo_key(&bystander_meta, &[0x33; 32]).unwrap();
        let enc_memo_other = seal_stealth_memo(&memo_key_other, "unrelated payment");

        let announced = vec![
            (
                out1.one_time_address,
                Amount::from_credits(125).unwrap(),
                out1.ephemeral_pub,
                out1.view_tag,
                enc_memo1,
                out1.kem_ciphertext.clone(),
            ),
            (
                out_other.one_time_address,
                Amount::from_credits(999).unwrap(),
                out_other.ephemeral_pub,
                out_other.view_tag,
                enc_memo_other,
                out_other.kem_ciphertext.clone(),
            ),
            (
                out2.one_time_address,
                Amount::from_bits(750_000),
                out2.ephemeral_pub,
                out2.view_tag,
                Vec::new(),
                out2.kem_ciphertext.clone(),
            ),
        ];

        let watched = desc.scan_watched_outputs(&announced);
        assert_eq!(watched.len(), 2);
        assert_eq!(watched[0].one_time_address, out1.one_time_address);
        assert_eq!(watched[0].amount, Amount::from_credits(125).unwrap());
        assert_eq!(watched[0].stealth_tweak, tweak1);
        assert_eq!(watched[0].memo.as_deref(), Some("Q4 Audit Grant #104"));

        assert_eq!(watched[1].one_time_address, out2.one_time_address);
        assert_eq!(watched[1].amount, Amount::from_bits(750_000));
        assert_eq!(watched[1].stealth_tweak, tweak2);
        assert_eq!(watched[1].memo, None);

        // Even knowing `stealth_tweak` and `spend_pub`, a watch-only holder cannot forge a valid
        // hybrid Schnorr + ML-DSA-65 `verify_stealth_claim` signature without `StealthKeypair`:
        let fake_sig = vec![0u8; 65];
        assert!(!verify_stealth_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &desc.stealth_view_key.spend_pub(),
            &watched[0].stealth_tweak,
            &fake_sig,
        ));
        // Only the full `StealthKeypair` can produce a valid claim signature:
        let real_sig = full_stealth_kp.sign_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
        );
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &desc.stealth_view_key.spend_pub(),
            &watched[0].stealth_tweak,
            &real_sig,
        ));
    }
}
