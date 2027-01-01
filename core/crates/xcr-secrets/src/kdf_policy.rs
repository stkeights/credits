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

//! 1,000-year Argon2id keystore work-factor policy & DoS ceilings (`[S5-H1]`).
//!
//! Default keystore sealing stays fast (`64 MiB, t = 3, p = 1 = 192 MiB-passes`, frozen
//! [`xcr_crypto::keystore_codec::KEYSTORE_KDF`]), while verification and re-wrapping ceilings
//! scale cleanly up to **`64 GiB-passes` (`65,536 MiB-passes` = `67,108,864 KiB-passes`)** so
//! wallets can raise Argon2id hardness across centuries of Moore's Law without hitting the former
//! `512 MiB-passes` wall or exposing callers to unbounded OOM/CPU DoS from untrusted headers.

use core::fmt;
use xcr_crypto::{Argon2Params, MAX_ARGON2_LANES, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PASSES};

/// Safe per-call Argon2id memory ceiling in KiB (`2 GiB = 2,097,152 KiB`), aligned with
/// [`xcr_crypto::MAX_ARGON2_MEMORY_KIB`] so every accepted header is executable without OOM.
pub const MAX_KDF_MEMORY_KIB: u32 = MAX_ARGON2_MEMORY_KIB;

/// Safe per-call Argon2id iteration ceiling (`256` passes), aligned with
/// [`xcr_crypto::MAX_ARGON2_PASSES`].
pub const MAX_KDF_ITERATIONS: u32 = MAX_ARGON2_PASSES;

/// Safe per-call Argon2id lane ceiling (`64` lanes), aligned with
/// [`xcr_crypto::MAX_ARGON2_LANES`].
pub const MAX_KDF_LANES: u32 = MAX_ARGON2_LANES;

/// 1,000-year Argon2id total work-factor ceiling expressed in MiB-passes (`65,536 MiB-passes` =
/// `64 GiB-passes`, `128x` above the legacy `512 MiB-passes` limit).
pub const MAX_KDF_WORK_FACTOR_MIB_PASSES: u64 = 65_536;

/// 1,000-year Argon2id total work-factor ceiling in KiB-passes (`m_kib * t <= 67,108,864`, i.e.
/// `64 GiB-passes` / `65,536 MiB-passes`).
pub const MAX_KDF_WORK_FACTOR: u64 = MAX_KDF_WORK_FACTOR_MIB_PASSES * 1_024;

/// Tighter work-factor cap (`512 MiB-passes` = `524,288 KiB-passes`) enforced on untrusted
/// remote / imported keystore headers across all slots (`slot_count * m_kib * t <= 512 MiB-passes`)
/// to guarantee a strict sub-second DoS budget.
pub const UNTRUSTED_MAX_KDF_WORK_FACTOR: u64 = 512 * 1_024;

/// Tighter per-call Argon2id memory ceiling (`256 MiB` = `262,144 KiB`) for untrusted / imported
/// keystore headers, matching [`xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_KIB`].
pub const UNTRUSTED_MAX_KDF_MEMORY_KIB: u32 = xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_KIB;

/// Tighter per-call Argon2id iteration ceiling (`64` passes) for untrusted / imported keystore
/// headers, matching [`xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_PASSES`].
pub const UNTRUSTED_MAX_KDF_ITERATIONS: u32 = xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_PASSES;

/// Tighter per-call Argon2id lane ceiling (`16` lanes) for untrusted / imported keystore headers,
/// matching [`xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_LANES`].
pub const UNTRUSTED_MAX_KDF_LANES: u32 = xcr_crypto::keystore_codec::KEYSTORE_KDF_MAX_LANES;

/// Strict dual-slot ceiling for Argon2id wallet keystores (`1` slot for `XCRENC05`, `2` slots for
/// `XCRENC06`). Prevents multi-slot KDF amplification DoS on untrusted keystore bytes.
pub const MAX_KEYSTORE_SLOTS: usize = 2;

/// Recommended Argon2id hardness presets for sealing or re-wrapping keystores across eras.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfPreset {
    /// Production 2027 default (`64 MiB, t = 3, p = 1` = `192 MiB-passes`).
    Standard,
    /// Hardened workstation/custody preset (`256 MiB, t = 4, p = 1` = `1 GiB-pass`).
    Hardened,
    /// Multi-decade archive preset (`1 GiB, t = 8, p = 1` = `8 GiB-passes`).
    Century,
    /// Maximum ceiling preset (`2 GiB, t = 32, p = 1` = `64 GiB-passes`).
    Millennium,
}

impl KdfPreset {
    /// Returns the concrete RFC 9106 [`Argon2Params`] for this preset.
    #[inline]
    pub const fn params(self) -> Argon2Params {
        match self {
            Self::Standard => xcr_crypto::keystore_codec::KEYSTORE_KDF,
            Self::Hardened => Argon2Params {
                m_kib: 256 * 1_024,
                t: 4,
                p: 1,
            },
            Self::Century => Argon2Params {
                m_kib: 1_024 * 1_024,
                t: 8,
                p: 1,
            },
            Self::Millennium => Argon2Params {
                m_kib: 2 * 1_024 * 1_024,
                t: 32,
                p: 1,
            },
        }
    }
}

/// Why an [`Argon2Params`] header was rejected by [`validate_kdf_params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfPolicyError {
    /// Violated RFC 9106 minimums (`m_kib < 8 * p`, `t == 0`, or `p == 0`) or Argon2 engine limits.
    InvalidArgon2Params,
    /// Requested memory exceeded the configured `max_memory_kib` cap.
    MemoryCapExceeded { requested_kib: u32, max_kib: u32 },
    /// Requested passes exceeded the configured `max_iterations` cap.
    IterationsCapExceeded { requested: u32, max: u32 },
    /// Requested lanes exceeded [`MAX_KDF_LANES`].
    LanesCapExceeded { requested: u32, max: u32 },
    /// Total work factor (`m_kib * t`, or `slot_count * m_kib * t`) exceeded the configured
    /// `max_work_factor` cap.
    WorkFactorCapExceeded {
        requested_kib_passes: u64,
        max_kib_passes: u64,
    },
    /// Keystore slot count was zero or exceeded the strict dual-slot cap ([`MAX_KEYSTORE_SLOTS`]).
    SlotCountCapExceeded {
        requested_slots: usize,
        max_slots: usize,
    },
}

impl fmt::Display for KdfPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgon2Params => f.write_str("invalid RFC 9106 Argon2id parameters"),
            Self::MemoryCapExceeded {
                requested_kib,
                max_kib,
            } => write!(
                f,
                "Argon2id memory {requested_kib} KiB exceeds cap {max_kib} KiB"
            ),
            Self::IterationsCapExceeded { requested, max } => {
                write!(f, "Argon2id iterations {requested} exceeds cap {max}")
            }
            Self::LanesCapExceeded { requested, max } => {
                write!(f, "Argon2id lanes {requested} exceeds cap {max}")
            }
            Self::WorkFactorCapExceeded {
                requested_kib_passes,
                max_kib_passes,
            } => write!(
                f,
                "Argon2id work factor {requested_kib_passes} KiB-passes exceeds cap {max_kib_passes} KiB-passes"
            ),
            Self::SlotCountCapExceeded {
                requested_slots,
                max_slots,
            } => write!(
                f,
                "keystore slot count {requested_slots} must be in 1..={max_slots}"
            ),
        }
    }
}

impl std::error::Error for KdfPolicyError {}

/// Computes single-slot `m_kib * t` (saturating `u64` KiB-passes).
#[inline]
pub const fn kdf_work_factor_kib_passes(params: Argon2Params) -> u64 {
    (params.m_kib as u64).saturating_mul(params.t as u64)
}

/// Computes worst-case multi-slot Argon2id work factor `slot_count * m_kib * t` (saturating `u64`
/// KiB-passes).
#[inline]
pub const fn kdf_total_work_factor_kib_passes(params: Argon2Params, slot_count: usize) -> u64 {
    (slot_count as u64).saturating_mul(kdf_work_factor_kib_passes(params))
}

/// Validates `params` against RFC 9106 minimums and the 1,000-year interactive ceilings
/// (`m_kib <= 2 GiB`, `t <= 256`, `p <= 64`, `m_kib * t <= 64 GiB-passes`).
///
/// # Examples
///
/// ```
/// use xcr_secrets::{KdfPreset, validate_kdf_params, validate_untrusted_kdf_params};
///
/// let std_params = KdfPreset::Standard.params();
/// assert!(validate_kdf_params(std_params).is_ok());
/// assert!(validate_untrusted_kdf_params(std_params, 2).is_ok());
/// ```
#[inline]
pub fn validate_kdf_params(params: Argon2Params) -> Result<(), KdfPolicyError> {
    validate_kdf_params_with_caps(
        params,
        MAX_KDF_MEMORY_KIB,
        MAX_KDF_ITERATIONS,
        MAX_KDF_WORK_FACTOR,
    )
}

/// Validates `params` and `slot_count` for untrusted or imported keystore bytes strictly BEFORE
/// executing Argon2id:
/// - `1 <= slot_count <= MAX_KEYSTORE_SLOTS` (`2`),
/// - `m_kib <= UNTRUSTED_MAX_KDF_MEMORY_KIB` (`256 MiB`),
/// - `t <= UNTRUSTED_MAX_KDF_ITERATIONS` (`64`),
/// - `p <= UNTRUSTED_MAX_KDF_LANES` (`16`),
/// - `slot_count * m_kib * t <= UNTRUSTED_MAX_KDF_WORK_FACTOR` (`512 MiB-passes`).
#[inline]
pub fn validate_untrusted_kdf_params(
    params: Argon2Params,
    slot_count: usize,
) -> Result<(), KdfPolicyError> {
    validate_kdf_params_for_slots(
        params,
        slot_count,
        UNTRUSTED_MAX_KDF_MEMORY_KIB,
        UNTRUSTED_MAX_KDF_ITERATIONS,
        UNTRUSTED_MAX_KDF_LANES,
        UNTRUSTED_MAX_KDF_WORK_FACTOR,
    )
}

/// Validates `params` and `slot_count` against explicit caller-chosen caps (never exceeding the
/// Argon2 engine's hard limits or [`MAX_KEYSTORE_SLOTS`]).
pub fn validate_kdf_params_for_slots(
    params: Argon2Params,
    slot_count: usize,
    max_memory_kib: u32,
    max_iterations: u32,
    max_lanes: u32,
    max_total_work_kib_passes: u64,
) -> Result<(), KdfPolicyError> {
    if slot_count == 0 || slot_count > MAX_KEYSTORE_SLOTS {
        return Err(KdfPolicyError::SlotCountCapExceeded {
            requested_slots: slot_count,
            max_slots: MAX_KEYSTORE_SLOTS,
        });
    }
    let eff_lanes = max_lanes.min(MAX_KDF_LANES);
    if params.p == 0 {
        return Err(KdfPolicyError::InvalidArgon2Params);
    }
    if params.p > eff_lanes {
        return Err(KdfPolicyError::LanesCapExceeded {
            requested: params.p,
            max: eff_lanes,
        });
    }
    validate_kdf_params_with_caps(
        params,
        max_memory_kib,
        max_iterations,
        max_total_work_kib_passes,
    )?;
    let total_work = kdf_total_work_factor_kib_passes(params, slot_count);
    if total_work > max_total_work_kib_passes {
        return Err(KdfPolicyError::WorkFactorCapExceeded {
            requested_kib_passes: total_work,
            max_kib_passes: max_total_work_kib_passes,
        });
    }
    Ok(())
}

/// Validates `params` against explicit caller-chosen memory, iteration, and work-factor caps
/// (never exceeding the Argon2 engine's hard bounds).
pub fn validate_kdf_params_with_caps(
    params: Argon2Params,
    max_memory_kib: u32,
    max_iterations: u32,
    max_work_factor_kib_passes: u64,
) -> Result<(), KdfPolicyError> {
    let eff_mem = max_memory_kib.min(MAX_KDF_MEMORY_KIB);
    let eff_iter = max_iterations.min(MAX_KDF_ITERATIONS);
    if params.p == 0 || params.p > MAX_KDF_LANES {
        return Err(if params.p == 0 {
            KdfPolicyError::InvalidArgon2Params
        } else {
            KdfPolicyError::LanesCapExceeded {
                requested: params.p,
                max: MAX_KDF_LANES,
            }
        });
    }
    if params.t == 0 {
        return Err(KdfPolicyError::InvalidArgon2Params);
    }
    if params.t > eff_iter {
        return Err(KdfPolicyError::IterationsCapExceeded {
            requested: params.t,
            max: eff_iter,
        });
    }
    if params.m_kib > eff_mem {
        return Err(KdfPolicyError::MemoryCapExceeded {
            requested_kib: params.m_kib,
            max_kib: eff_mem,
        });
    }
    params
        .validate()
        .map_err(|_| KdfPolicyError::InvalidArgon2Params)?;
    let work = kdf_work_factor_kib_passes(params);
    if work > max_work_factor_kib_passes {
        return Err(KdfPolicyError::WorkFactorCapExceeded {
            requested_kib_passes: work,
            max_kib_passes: max_work_factor_kib_passes,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_presets_and_1000_year_ceilings_validate_cleanly_and_reject_dos() {
        for preset in [
            KdfPreset::Standard,
            KdfPreset::Hardened,
            KdfPreset::Century,
            KdfPreset::Millennium,
        ] {
            assert!(validate_kdf_params(preset.params()).is_ok(), "{preset:?}");
        }
        // 1 GiB-pass (2x the legacy 512 MiB-passes wall) is accepted.
        assert!(validate_kdf_params(KdfPreset::Hardened.params()).is_ok());
        // 64 GiB-passes exact cap is accepted.
        assert_eq!(
            kdf_work_factor_kib_passes(KdfPreset::Millennium.params()),
            MAX_KDF_WORK_FACTOR
        );
        // 66 GiB-passes (2 GiB * 33) exceeds work-factor cap and is rejected immediately.
        assert!(matches!(
            validate_kdf_params(Argon2Params {
                m_kib: 2 * 1_024 * 1_024,
                t: 33,
                p: 1,
            }),
            Err(KdfPolicyError::WorkFactorCapExceeded { .. })
        ));
        // > 2 GiB memory is rejected immediately.
        assert!(matches!(
            validate_kdf_params(Argon2Params {
                m_kib: MAX_KDF_MEMORY_KIB + 1,
                t: 1,
                p: 1,
            }),
            Err(KdfPolicyError::MemoryCapExceeded { .. })
        ));
        // > 256 passes is rejected immediately.
        assert!(matches!(
            validate_kdf_params(Argon2Params {
                m_kib: 64,
                t: MAX_KDF_ITERATIONS + 1,
                p: 1,
            }),
            Err(KdfPolicyError::IterationsCapExceeded { .. })
        ));
    }

    #[test]
    fn untrusted_kdf_policy_enforces_dual_slot_cap_and_combined_work_factor() {
        // Production KEYSTORE_KDF (64 MiB * 3 = 192 MiB-passes) fits within 512 MiB-passes for
        // both 1-slot (192 MiB-passes) and 2-slot (384 MiB-passes) untrusted keystores.
        assert!(validate_untrusted_kdf_params(KdfPreset::Standard.params(), 1).is_ok());
        assert!(validate_untrusted_kdf_params(KdfPreset::Standard.params(), 2).is_ok());

        // Zero or >2 slots rejected immediately.
        assert_eq!(
            validate_untrusted_kdf_params(KdfPreset::Standard.params(), 0),
            Err(KdfPolicyError::SlotCountCapExceeded {
                requested_slots: 0,
                max_slots: MAX_KEYSTORE_SLOTS,
            })
        );
        assert_eq!(
            validate_untrusted_kdf_params(KdfPreset::Standard.params(), 3),
            Err(KdfPolicyError::SlotCountCapExceeded {
                requested_slots: 3,
                max_slots: MAX_KEYSTORE_SLOTS,
            })
        );

        // 256 MiB * 2 passes fits 1 slot (512 MiB-passes) but exceeds 512 MiB-passes across 2 slots (1,024 MiB-passes).
        let border = Argon2Params {
            m_kib: UNTRUSTED_MAX_KDF_MEMORY_KIB,
            t: 2,
            p: 1,
        };
        assert!(validate_untrusted_kdf_params(border, 1).is_ok());
        assert_eq!(
            validate_untrusted_kdf_params(border, 2),
            Err(KdfPolicyError::WorkFactorCapExceeded {
                requested_kib_passes: 2 * u64::from(UNTRUSTED_MAX_KDF_MEMORY_KIB) * 2,
                max_kib_passes: UNTRUSTED_MAX_KDF_WORK_FACTOR,
            })
        );

        // Oversized untrusted memory, iterations, and lanes are rejected immediately.
        assert!(matches!(
            validate_untrusted_kdf_params(
                Argon2Params {
                    m_kib: UNTRUSTED_MAX_KDF_MEMORY_KIB + 1,
                    t: 1,
                    p: 1,
                },
                1,
            ),
            Err(KdfPolicyError::MemoryCapExceeded { .. })
        ));
        assert!(matches!(
            validate_untrusted_kdf_params(
                Argon2Params {
                    m_kib: 64,
                    t: UNTRUSTED_MAX_KDF_ITERATIONS + 1,
                    p: 1,
                },
                1,
            ),
            Err(KdfPolicyError::IterationsCapExceeded { .. })
        ));
        assert!(matches!(
            validate_untrusted_kdf_params(
                Argon2Params {
                    m_kib: 256,
                    t: 1,
                    p: UNTRUSTED_MAX_KDF_LANES + 1,
                },
                1,
            ),
            Err(KdfPolicyError::LanesCapExceeded { .. })
        ));
    }
}
