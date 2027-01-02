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

//! Information-Theoretic **`K-of-N` Shamir Secret Sharing** (`GF(256)`) for Sovereign Guardian Backup.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]` / `[INTEROP-FROZEN]`: Pure `GF(256)` (`0x11D`) Lagrange
//!   interpolation, `xcrshare1_` encoding, Guardian Card formatting, and share MAC verification
//!   now delegate to `xcr-protocol` (`xcr_contracts::shamir_codec`), while the local QR rendering
//!   convenience method (`ShamirShare::to_qr_code`) remains here.

use core::fmt;

use xcr_contracts::shamir_codec as proto;

pub use xcr_contracts::shamir_codec::{
    SHAMIR_COEFF_DOMAIN, SHAMIR_SECRET_MAC_DOMAIN, SHAMIR_SET_ID_DOMAIN, SHAMIR_SHARE_CHK_DOMAIN,
    SHAMIR_URI_PREFIX, ShamirError,
};

use crate::keystore_v6::ZeroizingSeed;
use crate::qr::{QrCode, QrError};

/// Single `K-of-N` Shamir Guardian Share (`x in 1..=16`, `y` = 32-byte evaluation vector,
/// plus optional 4-byte `GF(256)` evaluation of the secret MAC for tamper detection).
#[derive(Clone, PartialEq, Eq)]
pub struct ShamirShare {
    pub threshold: u8,
    pub total_shares: u8,
    pub index: u8,
    pub set_id: [u8; 4],
    pub y: [u8; 32],
    pub mac_share: Option<[u8; 4]>,
}

impl fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShamirShare")
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field("index", &self.index)
            .field("set_id", &self.set_id)
            .field("y", &"[redacted]")
            .field("mac_share", &self.mac_share.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        xcr_secrets::wipe_bytes(&mut self.y);
        if let Some(ref mut mac) = self.mac_share {
            xcr_secrets::wipe_bytes(mac);
        }
    }
}

impl From<proto::ShamirShare> for ShamirShare {
    fn from(s: proto::ShamirShare) -> Self {
        Self {
            threshold: s.threshold,
            total_shares: s.total_shares,
            index: s.index,
            set_id: s.set_id,
            y: s.y,
            mac_share: s.mac_share,
        }
    }
}

impl ShamirShare {
    pub const PREFIX: &'static str = SHAMIR_URI_PREFIX;

    fn to_proto(&self) -> proto::ShamirShare {
        proto::ShamirShare {
            threshold: self.threshold,
            total_shares: self.total_shares,
            index: self.index,
            set_id: self.set_id,
            y: self.y,
            mac_share: self.mac_share,
        }
    }

    /// Encodes this share as `xcrshare1_<K>of<N>_<idx>_<setid8>_<y72|y64>_<chk8>` (fits in a small QR!).
    pub fn to_uri(&self) -> String {
        self.to_proto().to_uri()
    }

    /// Parses a canonical authenticated `xcrshare1_` URI (rejects unauthenticated legacy shares).
    pub fn from_uri(uri: &str) -> Result<Self, ShamirError> {
        proto::ShamirShare::from_uri(uri).map(Self::from)
    }

    /// Explicit opt-in legacy parser accepting historical 32-byte unauthenticated `xcrshare1_`
    /// shares (`mac_share == None`).
    pub fn from_uri_legacy(uri: &str) -> Result<Self, ShamirError> {
        proto::ShamirShare::from_uri_legacy(uri).map(Self::from)
    }

    /// Formats a printable Guardian Card containing both the URI and 24-word evaluation table.
    pub fn format_guardian_card(&self) -> String {
        self.to_proto().format_guardian_card()
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }
}

/// Splits `secret` into `total_shares` (`N`) shares with reconstruction threshold `threshold` (`K`).
pub fn split_secret_shamir(
    secret: &[u8; 32],
    threshold: u8,
    total_shares: u8,
    entropy: &[u8; 32],
) -> Result<Vec<ShamirShare>, ShamirError> {
    proto::split_secret_shamir(secret, threshold, total_shares, entropy)
        .map(|shares| shares.into_iter().map(ShamirShare::from).collect())
}

/// Reconstructs the 32-byte master seed from at least `threshold` distinct authenticated
/// `ShamirShare`s (refusing unauthenticated legacy shares lacking `mac_share`).
pub fn combine_secret_shamir(shares: &[ShamirShare]) -> Result<ZeroizingSeed, ShamirError> {
    let proto_shares: Vec<proto::ShamirShare> = shares.iter().map(ShamirShare::to_proto).collect();
    proto::combine_secret_shamir(&proto_shares)
}

/// Explicit opt-in reconstruction for unauthenticated shares (`mac_share == None`), intended for
/// callers where an outer AEAD tag authenticates the reconstructed key (such as
/// [`crate::estate_seal`]) or for historical backup recovery.
pub fn combine_secret_shamir_legacy_unauthenticated(
    shares: &[ShamirShare],
) -> Result<ZeroizingSeed, ShamirError> {
    let proto_shares: Vec<proto::ShamirShare> = shares.iter().map(ShamirShare::to_proto).collect();
    proto::combine_secret_shamir_legacy_unauthenticated(&proto_shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_2_of_3_and_3_of_5_reconstruct_across_any_subset_and_qr() {
        let seed = [0x9C; 32];
        let shares = split_secret_shamir(&seed, 2, 3, &[0x11; 32]).unwrap();
        assert_eq!(shares.len(), 3);

        // Verify URI + QR roundtrip on every share:
        for sh in &shares {
            let uri = sh.to_uri();
            assert_eq!(ShamirShare::from_uri(&uri).unwrap(), *sh);
            assert!(sh.to_qr_code().is_ok());
        }

        // Any 2-of-3 combination recovers exact master seed:
        assert_eq!(
            combine_secret_shamir(&[shares[0].clone(), shares[1].clone()])
                .unwrap()
                .as_bytes(),
            &seed
        );
        assert_eq!(
            combine_secret_shamir(&[shares[0].clone(), shares[2].clone()])
                .unwrap()
                .as_bytes(),
            &seed
        );
        assert_eq!(
            combine_secret_shamir(&[shares[1].clone(), shares[2].clone()])
                .unwrap()
                .as_bytes(),
            &seed
        );

        // 1 share alone is rejected, and duplicating share #1 is rejected:
        assert!(combine_secret_shamir(&[shares[0].clone()]).is_err());
        assert_eq!(
            combine_secret_shamir(&[shares[0].clone(), shares[0].clone()]).err(),
            Some(ShamirError::DuplicateShareIndex(1))
        );

        // 3-of-5 non-contiguous subset `(shares[1], shares[3], shares[4])`:
        let s5 = split_secret_shamir(&seed, 3, 5, &[0x22; 32]).unwrap();
        let rec5 = combine_secret_shamir(&[s5[1].clone(), s5[3].clone(), s5[4].clone()]).unwrap();
        assert_eq!(rec5.as_bytes(), &seed);
        // Supplying all 5 consistent shares also succeeds:
        assert_eq!(combine_secret_shamir(&s5).unwrap().as_bytes(), &seed);
    }

    #[test]
    fn tampered_share_with_recomputed_uri_checksum_and_inconsistent_extra_share_are_rejected() {
        let seed = [0x4D; 32];
        let shares = split_secret_shamir(&seed, 2, 3, &[0x77; 32]).unwrap();

        // Attacker modifies y[0] and recomputes a valid outer URI checksum (`to_uri` -> `from_uri`):
        let mut forged = shares[0].clone();
        forged.y[0] ^= 1;
        let forged_uri = forged.to_uri();
        let reparsed = ShamirShare::from_uri(&forged_uri).unwrap();
        assert_eq!(
            combine_secret_shamir(&[reparsed, shares[1].clone()]).err(),
            Some(ShamirError::ChecksumFailed)
        );

        // Supplying > K shares (3 shares for 2-of-3) where share #3 lies off the polynomial fails:
        let mut bad_extra = shares[2].clone();
        bad_extra.y[5] ^= 0x80;
        let bad_extra_uri = bad_extra.to_uri();
        let reparsed_extra = ShamirShare::from_uri(&bad_extra_uri).unwrap();
        assert_eq!(
            combine_secret_shamir(&[shares[0].clone(), shares[1].clone(), reparsed_extra]).err(),
            Some(ShamirError::ChecksumFailed)
        );

        // Duplicate index in extra share (> K) is also caught:
        assert_eq!(
            combine_secret_shamir(&[shares[0].clone(), shares[1].clone(), shares[0].clone()]).err(),
            Some(ShamirError::DuplicateShareIndex(1))
        );

        // Legacy 32-byte URI (without mac_share) is refused by default hardened `from_uri` and
        // `combine_secret_shamir`, and recovers only via explicit `_legacy` opt-in methods:
        let mut legacy0 = shares[0].clone();
        let mut legacy1 = shares[1].clone();
        legacy0.mac_share = None;
        legacy1.mac_share = None;
        assert_eq!(
            ShamirShare::from_uri(&legacy0.to_uri()).err(),
            Some(ShamirError::UnauthenticatedShare)
        );
        let l0 = ShamirShare::from_uri_legacy(&legacy0.to_uri()).unwrap();
        let l1 = ShamirShare::from_uri_legacy(&legacy1.to_uri()).unwrap();
        assert_eq!(
            combine_secret_shamir(&[l0.clone(), l1.clone()]).err(),
            Some(ShamirError::UnauthenticatedShare)
        );
        assert_eq!(
            combine_secret_shamir_legacy_unauthenticated(&[l0, l1])
                .unwrap()
                .as_bytes(),
            &seed
        );
    }
}
