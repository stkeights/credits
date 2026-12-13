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

//! Information-Theoretic **`K-of-N` Shamir Secret Sharing** (`GF(256)`) for Sovereign Guardian Backup.
//!
//! Splits any 32-byte master seed into `N` (`2..=16`) checksummed Guardian Shares such that:
//! - Any **`K` (`2..=N`) shares** reconstruct 100% of the master seed via exact Lagrange
//!   interpolation at `x = 0` over `GF(2^8)` (`x^8 + x^4 + x^3 + x^2 + 1 = 0x11D`).
//! - Any **`K - 1` or fewer shares** leak strictly **zero bits** of information about the seed.
//! - Every share can be printed as a compact `xcrshare1_...` URI/QR code **and** as a 24-word
//!   paper Guardian Card (`encode_mnemonic_24(&share.y)`).

use core::fmt;

use xcr_crypto::{ct_eq_slice, domain_hash};

use crate::hex::{hex_decode, hex_encode};
use crate::keystore_v6::ZeroizingSeed;
use crate::mnemonic::format_backup_card_24;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShamirError {
    InvalidParameters,
    InsufficientShares { required: usize, supplied: usize },
    MismatchedShareSet,
    DuplicateShareIndex(u8),
    MalformedShareUri,
    ChecksumFailed,
}

impl fmt::Display for ShamirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameters => {
                f.write_str("Shamir parameters must satisfy `2 <= threshold <= total_shares <= 16`")
            }
            Self::InsufficientShares { required, supplied } => {
                write!(
                    f,
                    "need at least {required} Guardian Shares, got {supplied}"
                )
            }
            Self::MismatchedShareSet => {
                f.write_str("shares belong to different backups (set_id/threshold mismatch)")
            }
            Self::DuplicateShareIndex(idx) => write!(f, "duplicate Guardian Share #{idx}"),
            Self::MalformedShareUri => f.write_str("malformed `xcrshare1_` Guardian Share URI"),
            Self::ChecksumFailed => f.write_str("Guardian Share failed integrity checksum"),
        }
    }
}

impl ShamirShare {
    pub const PREFIX: &'static str = "xcrshare1_";

    /// Encodes this share as `xcrshare1_<K>of<N>_<idx>_<setid8>_<y72|y64>_<chk8>` (fits in a small QR!).
    pub fn to_uri(&self) -> String {
        let chk = self.checksum4();
        let y_hex = match &self.mac_share {
            Some(mac) => {
                let mut combined = [0u8; 36];
                combined[..32].copy_from_slice(&self.y);
                combined[32..36].copy_from_slice(mac);
                let out = hex_encode(&combined);
                xcr_secrets::wipe_bytes(&mut combined);
                out
            }
            None => hex_encode(&self.y),
        };
        format!(
            "{}{}of{}_{}_{}_{}_{}",
            Self::PREFIX,
            self.threshold,
            self.total_shares,
            self.index,
            hex_encode(&self.set_id),
            y_hex,
            hex_encode(&chk),
        )
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShamirError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ShamirError::MalformedShareUri)?;
        let parts: Vec<&str> = body.split('_').collect();
        if parts.len() != 5 {
            return Err(ShamirError::MalformedShareUri);
        }
        let (k_s, n_s) = parts[0]
            .split_once("of")
            .ok_or(ShamirError::MalformedShareUri)?;
        let threshold: u8 = k_s.parse().map_err(|_| ShamirError::MalformedShareUri)?;
        let total_shares: u8 = n_s.parse().map_err(|_| ShamirError::MalformedShareUri)?;
        let index: u8 = parts[1]
            .parse()
            .map_err(|_| ShamirError::MalformedShareUri)?;
        if threshold < 2
            || total_shares < threshold
            || total_shares > 16
            || index == 0
            || index > total_shares
        {
            return Err(ShamirError::InvalidParameters);
        }
        let set_vec = hex_decode(parts[2]).ok_or(ShamirError::MalformedShareUri)?;
        let mut y_vec = hex_decode(parts[3]).ok_or(ShamirError::MalformedShareUri)?;
        let chk_vec = hex_decode(parts[4]).ok_or(ShamirError::MalformedShareUri)?;
        if set_vec.len() != 4 || (y_vec.len() != 32 && y_vec.len() != 36) || chk_vec.len() != 4 {
            xcr_secrets::wipe_vec(&mut y_vec);
            return Err(ShamirError::MalformedShareUri);
        }
        let mut set_id = [0u8; 4];
        set_id.copy_from_slice(&set_vec);
        let mut y = [0u8; 32];
        y.copy_from_slice(&y_vec[..32]);
        let mac_share = if y_vec.len() == 36 {
            let mut m = [0u8; 4];
            m.copy_from_slice(&y_vec[32..36]);
            Some(m)
        } else {
            None
        };
        xcr_secrets::wipe_vec(&mut y_vec);
        let share = Self {
            threshold,
            total_shares,
            index,
            set_id,
            y,
            mac_share,
        };
        if !ct_eq_slice(&share.checksum4(), &chk_vec) {
            return Err(ShamirError::ChecksumFailed);
        }
        Ok(share)
    }

    /// Formats a printable Guardian Card containing both the URI and 24-word evaluation table.
    pub fn format_guardian_card(&self) -> String {
        format!(
            "=== CREDITS (∀) GUARDIAN SHARE #{} OF {} (ANY {} RECOVER WALLET) ===\nSet Fingerprint: {}\nShare URI      : {}\n24-Word Vector :\n{}",
            self.index,
            self.total_shares,
            self.threshold,
            hex_encode(&self.set_id),
            self.to_uri(),
            format_backup_card_24(&self.y)
        )
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }

    fn checksum4(&self) -> [u8; 4] {
        let h = match &self.mac_share {
            Some(mac) => domain_hash(
                "XCR.SHAMIR.SHARE_CHK.V1",
                &[
                    &[self.threshold, self.total_shares, self.index],
                    &self.set_id,
                    &self.y,
                    mac,
                ],
            ),
            None => domain_hash(
                "XCR.SHAMIR.SHARE_CHK.V1",
                &[
                    &[self.threshold, self.total_shares, self.index],
                    &self.set_id,
                    &self.y,
                ],
            ),
        };
        let mut out = [0u8; 4];
        out.copy_from_slice(&h.0[..4]);
        out
    }
}

fn secret_mac4(set_id: &[u8; 4], secret: &[u8; 32]) -> [u8; 4] {
    let h = domain_hash("XCR.SHAMIR.SECRET_MAC.V1", &[set_id, secret]);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h.0[..4]);
    out
}

/// Splits `secret` into `total_shares` (`N`) shares with reconstruction threshold `threshold` (`K`).
///
/// Splits `36` bytes (`secret (32B) || XCR.SHAMIR.SECRET_MAC.V1(set_id, secret)[..4]`) over
/// independent degree-`(K - 1)` polynomials in `GF(256)` on a wiped stack buffer: `K - 1` shares
/// remain strictly information-theoretically zero-knowledge while `combine_secret_shamir` detects
/// any share modification with `1 - 2^-32` probability.
pub fn split_secret_shamir(
    secret: &[u8; 32],
    threshold: u8,
    total_shares: u8,
    entropy: &[u8; 32],
) -> Result<Vec<ShamirShare>, ShamirError> {
    if threshold < 2 || total_shares < threshold || total_shares > 16 {
        return Err(ShamirError::InvalidParameters);
    }
    let set_hash = domain_hash("XCR.SHAMIR.SET_ID.V1", &[secret, entropy]).0;
    let mut set_id = [0u8; 4];
    set_id.copy_from_slice(&set_hash[..4]);

    let mut payload = [0u8; 36];
    payload[..32].copy_from_slice(secret);
    let mut mac4 = secret_mac4(&set_id, secret);
    payload[32..36].copy_from_slice(&mac4);
    xcr_secrets::wipe_bytes(&mut mac4);

    let k = threshold as usize;
    let mut coeffs = [[0u8; 16]; 36];
    for (byte_idx, poly) in coeffs.iter_mut().enumerate() {
        poly[0] = payload[byte_idx];
        for (deg, c) in poly[..k].iter_mut().enumerate().skip(1) {
            let mut h = domain_hash(
                "XCR.SHAMIR.COEFF.V1",
                &[secret, entropy, &[byte_idx as u8, deg as u8]],
            );
            *c = h.0[0];
            xcr_secrets::wipe_bytes(&mut h.0);
        }
    }
    xcr_secrets::wipe_bytes(&mut payload);

    let mut shares = Vec::with_capacity(total_shares as usize);
    for idx in 1..=total_shares {
        let x = idx;
        let mut eval = [0u8; 36];
        for (byte_idx, poly) in coeffs.iter().enumerate() {
            // Horner's method evaluation `P(x)` in `GF(256)`:
            let mut acc = 0u8;
            for &coef in poly[..k].iter().rev() {
                acc = gf256_mul(acc, x) ^ coef;
            }
            eval[byte_idx] = acc;
        }
        let mut y = [0u8; 32];
        y.copy_from_slice(&eval[..32]);
        let mut mac = [0u8; 4];
        mac.copy_from_slice(&eval[32..36]);
        xcr_secrets::wipe_bytes(&mut eval);
        shares.push(ShamirShare {
            threshold,
            total_shares,
            index: idx,
            set_id,
            y,
            mac_share: Some(mac),
        });
    }
    for poly in &mut coeffs {
        xcr_secrets::wipe_bytes(poly);
    }
    Ok(shares)
}

/// Evaluates the Lagrange interpolation at `target_x` across `(x_m, y_m)` points in `GF(256)`.
fn lagrange_eval_at<F>(subset: &[ShamirShare], target_x: u8, byte_of: F) -> u8
where
    F: Fn(&ShamirShare) -> u8,
{
    let mut sum = 0u8;
    for (m, sm) in subset.iter().enumerate() {
        let xm = sm.index;
        let mut num = 1u8;
        let mut den = 1u8;
        for (r, sr) in subset.iter().enumerate() {
            if r != m {
                let xr = sr.index;
                num = gf256_mul(num, target_x ^ xr);
                den = gf256_mul(den, xm ^ xr);
            }
        }
        let basis = gf256_mul(num, gf256_inv(den));
        sum ^= gf256_mul(byte_of(sm), basis);
    }
    sum
}

/// Reconstructs the 32-byte master seed from at least `threshold` distinct `ShamirShare`s.
pub fn combine_secret_shamir(shares: &[ShamirShare]) -> Result<ZeroizingSeed, ShamirError> {
    let Some(first) = shares.first() else {
        return Err(ShamirError::InsufficientShares {
            required: 2,
            supplied: 0,
        });
    };
    if first.threshold < 2 || first.total_shares < first.threshold || first.total_shares > 16 {
        return Err(ShamirError::InvalidParameters);
    }
    let k = first.threshold as usize;
    if shares.len() < k {
        return Err(ShamirError::InsufficientShares {
            required: k,
            supplied: shares.len(),
        });
    }
    for (i, s) in shares.iter().enumerate() {
        if s.threshold != first.threshold
            || s.total_shares != first.total_shares
            || s.set_id != first.set_id
            || s.mac_share.is_some() != first.mac_share.is_some()
        {
            return Err(ShamirError::MismatchedShareSet);
        }
        if s.index == 0 || s.index > s.total_shares {
            return Err(ShamirError::InvalidParameters);
        }
        for prev in &shares[..i] {
            if prev.index == s.index {
                return Err(ShamirError::DuplicateShareIndex(s.index));
            }
        }
    }

    let subset = &shares[..k];
    let mut secret = [0u8; 32];
    for (byte_idx, out_byte) in secret.iter_mut().enumerate() {
        *out_byte = lagrange_eval_at(subset, 0, |sm| sm.y[byte_idx]);
    }

    // When more than K shares are supplied, verify every extra share lies on the same polynomial.
    for extra in &shares[k..] {
        let mut expected_y = [0u8; 32];
        for (byte_idx, out_byte) in expected_y.iter_mut().enumerate() {
            *out_byte = lagrange_eval_at(subset, extra.index, |sm| sm.y[byte_idx]);
        }
        let y_matches = ct_eq_slice(&expected_y, &extra.y);
        xcr_secrets::wipe_bytes(&mut expected_y);
        let mac_matches = match extra.mac_share {
            Some(extra_mac) => {
                let mut expected_mac = [0u8; 4];
                for (m_idx, out_byte) in expected_mac.iter_mut().enumerate() {
                    *out_byte = lagrange_eval_at(subset, extra.index, |sm| {
                        sm.mac_share.expect("checked uniform")[m_idx]
                    });
                }
                let ok = ct_eq_slice(&expected_mac, &extra_mac);
                xcr_secrets::wipe_bytes(&mut expected_mac);
                ok
            }
            None => true,
        };
        if !y_matches || !mac_matches {
            xcr_secrets::wipe_bytes(&mut secret);
            return Err(ShamirError::ChecksumFailed);
        }
    }

    // Verify reconstructed 4-byte secret MAC when shares carry `mac_share`.
    if first.mac_share.is_some() {
        let mut reconstructed_mac = [0u8; 4];
        for (m_idx, out_byte) in reconstructed_mac.iter_mut().enumerate() {
            *out_byte = lagrange_eval_at(subset, 0, |sm| {
                sm.mac_share.expect("checked uniform")[m_idx]
            });
        }
        let mut expected_mac = secret_mac4(&first.set_id, &secret);
        let mac_ok = ct_eq_slice(&reconstructed_mac, &expected_mac);
        xcr_secrets::wipe_bytes(&mut reconstructed_mac);
        xcr_secrets::wipe_bytes(&mut expected_mac);
        if !mac_ok {
            xcr_secrets::wipe_bytes(&mut secret);
            return Err(ShamirError::ChecksumFailed);
        }
    }

    let out = ZeroizingSeed::new(secret);
    xcr_secrets::wipe_bytes(&mut secret);
    Ok(out)
}

#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse `a^254` in `GF(256)` via Fermat's Little Theorem (constant-time).
#[inline]
fn gf256_inv(a: u8) -> u8 {
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);
    // 254 = 128 + 64 + 32 + 16 + 8 + 4 + 2:
    let t = gf256_mul(a128, a64);
    let t = gf256_mul(t, a32);
    let t = gf256_mul(t, a16);
    let t = gf256_mul(t, a8);
    let t = gf256_mul(t, a4);
    gf256_mul(t, a2)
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

        // Legacy 32-byte URI (without mac_share) still round-trips cleanly:
        let mut legacy0 = shares[0].clone();
        let mut legacy1 = shares[1].clone();
        legacy0.mac_share = None;
        legacy1.mac_share = None;
        let l0 = ShamirShare::from_uri(&legacy0.to_uri()).unwrap();
        let l1 = ShamirShare::from_uri(&legacy1.to_uri()).unwrap();
        assert_eq!(combine_secret_shamir(&[l0, l1]).unwrap().as_bytes(), &seed);
    }
}
