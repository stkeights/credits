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
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `xcrwatch1:` URI encoding/decoding, `XCRWCH01` byte framing,
//!   and stealth-output scanning now delegate to `xcr-protocol` (`xcr_contracts::watch_uri`),
//!   while local owner-only file persistence (`save_watch_file` / `load_watch_file`) remains here.

use core::fmt;
use std::io;
use std::path::Path;

use xcr_contracts::watch_uri as proto;
use xcr_crypto::{PublicKey, StealthMetaAddress, StealthViewKey};
use xcr_primitives::Address;

pub use xcr_contracts::watch_uri::{
    AnnouncedStealthRecord, MAX_WATCH_FILE_BYTES, MAX_WATCH_HANDLE_BYTES, WATCH_ONLY_CHECKSUM_TAG,
    WATCH_ONLY_FILE_MAGIC, WATCH_ONLY_URI_PREFIX, WATCH_ONLY_URI_VERSION, WatchUriError,
    WatchedStealthReceipt,
};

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
        self.to_proto() == other.to_proto()
    }
}

impl Eq for WatchOnlyDescriptor {}

impl From<proto::WatchOnlyDescriptor> for WatchOnlyDescriptor {
    fn from(d: proto::WatchOnlyDescriptor) -> Self {
        Self {
            account_address: d.account_address,
            account_pubkey: d.account_pubkey,
            stealth_view_key: d.stealth_view_key,
            handle_hint: d.handle_hint,
        }
    }
}

fn watch_uri_err_str(err: WatchUriError) -> &'static str {
    match err {
        WatchUriError::MissingUriPrefix => "missing xcrwatch1: descriptor URI prefix",
        WatchUriError::InvalidPayloadLength => "invalid xcrwatch1: descriptor byte length",
        WatchUriError::InvalidHex => "invalid hexadecimal in xcrwatch1: URI",
        WatchUriError::ChecksumMismatch => "xcrwatch1: descriptor checksum mismatch",
        WatchUriError::UnsupportedVersion(_) => "unsupported xcrwatch1: descriptor version",
        WatchUriError::HandleTooLong => "xcrwatch1: handle_len exceeds 40-byte maximum",
        WatchUriError::InvalidHandleFraming => {
            "xcrwatch1: payload length does not match handle_len"
        }
        WatchUriError::InvalidPublicKey => "invalid 33-byte account PublicKey in xcrwatch1: URI",
        WatchUriError::AccountPubkeyMismatch => {
            "xcrwatch1: account_pubkey does not match account_address"
        }
        WatchUriError::InvalidStealthViewKey => "invalid StealthViewKey in xcrwatch1: URI",
        WatchUriError::InvalidHandleUtf8 => "invalid UTF-8 handle hint in xcrwatch1: URI",
        WatchUriError::NonCanonicalHandle => {
            "xcrwatch1: handle hint must be trimmed lowercase UTF-8"
        }
        WatchUriError::FileTooLarge => "watch-only descriptor file exceeds 16 KiB size bound",
        WatchUriError::InvalidFileMagic => "invalid watch-only file header (expected XCRWCH01)",
        WatchUriError::InvalidFileUtf8 => "watch-only file body is not valid UTF-8",
        WatchUriError::InvalidFileStructure => {
            "watch-only file must contain exactly one xcrwatch1: descriptor line"
        }
    }
}

impl WatchOnlyDescriptor {
    fn to_proto(&self) -> proto::WatchOnlyDescriptor {
        proto::WatchOnlyDescriptor {
            account_address: self.account_address,
            account_pubkey: self.account_pubkey,
            stealth_view_key: self.stealth_view_key.clone(),
            handle_hint: self.handle_hint.clone(),
        }
    }

    /// Derives a watch-only descriptor from a 32-byte wallet seed (or network-scoped keys seed),
    /// matching [`crate::wallet_keys::account_keypair`] and [`crate::wallet_keys::stealth_keypair`]
    /// (`STEALTH_KEY_TAG = "XCR.WALLET.STEALTH_KEY.V1"`) 100% while retaining zero spending keys.
    pub fn from_master_seed(master_seed: &[u8; 32], handle_hint: Option<&str>) -> Self {
        proto::WatchOnlyDescriptor::from_master_seed(master_seed, handle_hint).into()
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
        self.to_proto().account_pubkey_bytes()
    }

    /// Encodes this descriptor into the canonical `xcrwatch1:<hex>` URI wire format.
    pub fn encode_uri(&self) -> String {
        self.to_proto().encode_uri()
    }

    /// Decodes and validates a canonical `xcrwatch1:<hex>` URI, verifying prefix, hex, version,
    /// `account_pubkey.to_address() == account_address`, `StealthViewKey`, UTF-8 handle bounds,
    /// and constant-time 4-byte domain checksum.
    pub fn decode_uri(uri: &str) -> Result<Self, &'static str> {
        proto::WatchOnlyDescriptor::decode_uri(uri)
            .map(Self::from)
            .map_err(watch_uri_err_str)
    }

    /// Persists this descriptor to `path` with owner-only OS permissions (`0600` on Unix,
    /// protected owner ACL on Windows) using the `XCRWCH01` magic header and checksummed URI line.
    pub fn save_watch_file(&self, path: &Path) -> io::Result<()> {
        let mut bytes = self.to_proto().encode_watch_file_bytes();
        let res = crate::owner_only::write_owner_only_file(path, &bytes);
        xcr_secrets::wipe_vec(&mut bytes);
        res
    }

    /// Loads and verifies a persisted `XCRWCH01` watch-only descriptor file via owner-only
    /// bounded I/O (`xcr_secrets::read_owner_only_file_capped`), refusing symlinks, world-readable
    /// files, oversized files (> 16 KiB), wrong magic headers, malformed payloads, or invalid
    /// checksums.
    pub fn load_watch_file(path: &Path) -> io::Result<Self> {
        let mut raw = xcr_secrets::read_owner_only_file_capped(path, MAX_WATCH_FILE_BYTES)?;
        let res = proto::WatchOnlyDescriptor::decode_watch_file_bytes(&raw)
            .map(Self::from)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, watch_uri_err_str(e)));
        xcr_secrets::wipe_vec(&mut raw);
        res
    }

    /// Scans announced V3 stealth outputs using only [`StealthViewKey::scan_and_open_with_memo_key`]
    /// and decrypts any attached payment memo via [`xcr_crypto::open_stealth_memo`].
    pub fn scan_watched_outputs(
        &self,
        announced: &[AnnouncedStealthRecord],
    ) -> Vec<WatchedStealthReceipt> {
        self.to_proto().scan_watched_outputs(announced)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{hex_decode, hex_encode};
    use std::fs;
    use xcr_crypto::{
        derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo_v2,
        verify_stealth_claim,
    };
    use xcr_primitives::Amount;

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
        // 1 (ver) + 32 (addr) + 33 (pubkey) + 160 (view_key) + 1 (hlen) + 13 ("@treasury.xcr") + 4 (chk) = 244 bytes
        assert_eq!(raw.len(), 244);
        assert_eq!(raw[0], 1);
        assert_eq!(&raw[1..33], desc.account_address.as_bytes());
        assert_eq!(raw[33], desc.account_pubkey.scheme as u8);
        assert_eq!(&raw[34..66], desc.account_pubkey.merkle_root.as_bytes());
        assert_eq!(&raw[66..226], &desc.stealth_view_key.to_bytes());
        assert_eq!(raw[226], 13);
        assert_eq!(&raw[227..240], b"@treasury.xcr");
        let expected_chk = domain_hash("XCR.WATCH_ONLY.URI.V1", &[&raw[..240]]).0;
        assert_eq!(&raw[240..244], &expected_chk[..4]);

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
        let watch_path = dir.join("treasury.watch");

        let desc = WatchOnlyDescriptor::from_master_seed(&[0x99u8; 32], Some("@dao.xcr"));
        desc.save_watch_file(&watch_path).unwrap();
        assert!(crate::owner_only::is_owner_only(&watch_path));

        let loaded = WatchOnlyDescriptor::load_watch_file(&watch_path).unwrap();
        assert_eq!(loaded, desc);

        // Corrupt the checksum at the end of the owner-only file and ensure load_watch_file refuses it:
        let mut text = fs::read_to_string(&watch_path).unwrap();
        let replace_char = if text.trim_end().ends_with('a') {
            'b'
        } else {
            'a'
        };
        let trimmed_len = text.trim_end().len();
        text.replace_range(trimmed_len - 1..trimmed_len, &replace_char.to_string());
        crate::owner_only::write_owner_only_file(&watch_path, text.as_bytes()).unwrap();
        assert_eq!(
            WatchOnlyDescriptor::load_watch_file(&watch_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Wrong magic header is refused:
        let bad_magic = format!("BADMAGIC\n{}\n", desc.encode_uri());
        crate::owner_only::write_owner_only_file(&watch_path, bad_magic.as_bytes()).unwrap();
        assert_eq!(
            WatchOnlyDescriptor::load_watch_file(&watch_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Oversized (> 16 KiB) file is refused by the bounded owner-only reader:
        crate::owner_only::write_owner_only_file(
            &watch_path,
            &vec![b'a'; MAX_WATCH_FILE_BYTES + 1],
        )
        .unwrap();
        assert_eq!(
            WatchOnlyDescriptor::load_watch_file(&watch_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Plain non-owner-only file (e.g. world-readable) is refused with PermissionDenied:
        let _ = fs::remove_file(&watch_path);
        fs::write(&watch_path, format!("XCRWCH01\n{}\n", desc.encode_uri())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&watch_path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert_eq!(
            WatchOnlyDescriptor::load_watch_file(&watch_path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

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
        let enc_memo1 = seal_stealth_memo_v2(&memo_key1, "Q4 Audit Grant #104");

        let (out2, tweak2, _memo_key2) =
            derive_stealth_output_with_memo_key(&desc.stealth_meta_address(), &[0x22; 32]).unwrap();

        let (out_other, _, memo_key_other) =
            derive_stealth_output_with_memo_key(&bystander_meta, &[0x33; 32]).unwrap();
        let enc_memo_other = seal_stealth_memo_v2(&memo_key_other, "unrelated payment");

        let announced = vec![
            (
                out1.one_time_address,
                Amount::from_credits(125).unwrap(),
                out1.ephemeral_pub,
                out1.view_tag,
                enc_memo1,
                out1.kem_ciphertext.clone(),
                out1.janus_tag,
                out1.out_ciphertext.clone(),
            ),
            (
                out_other.one_time_address,
                Amount::from_credits(999).unwrap(),
                out_other.ephemeral_pub,
                out_other.view_tag,
                enc_memo_other,
                out_other.kem_ciphertext.clone(),
                out_other.janus_tag,
                out_other.out_ciphertext.clone(),
            ),
            (
                out2.one_time_address,
                Amount::from_bits(750_000),
                out2.ephemeral_pub,
                out2.view_tag,
                Vec::new(),
                out2.kem_ciphertext.clone(),
                out2.janus_tag,
                out2.out_ciphertext.clone(),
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
        assert!(xcr_crypto::StealthClaim::from_bytes(&fake_sig).is_none());
        // Only the full `StealthKeypair` can produce a valid claim signature:
        let real_claim = full_stealth_kp.sign_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &watched[0].stealth_tweak,
        );
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &real_claim,
        ));
    }
}
