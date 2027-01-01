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

//! Target 6: `wal_frame` (`XCRWAL02` / `XCRPND02`) / `raid6` `GF(2^8)` ECC field axioms &
//! dual-sector recovery / `decompress_lz77` output & expansion-ratio bounds.

use xcr_codec::lz77::{MAX_EXPANSION_RATIO, decompress_lz77};
use xcr_primitives::EpochId;
use xcr_state::WalRecord;
use xcr_state::disk_formats::{
    decode_wal_record_frame, encode_wal_record_frame_into, gf256_inv, gf256_mul,
};

/// Verifies `GF(2^8)` field axioms (commutativity, identity, zero, distributivity, exact inverse).
pub fn check_gf256_field_axioms(a: u8, b: u8, c: u8) {
    assert_eq!(gf256_mul(a, b), gf256_mul(b, a));
    assert_eq!(gf256_mul(a, 0), 0);
    assert_eq!(gf256_mul(a, 1), a);
    assert_eq!(gf256_mul(a, b ^ c), gf256_mul(a, b) ^ gf256_mul(a, c));
    assert_eq!(gf256_mul(gf256_mul(a, b), c), gf256_mul(a, gf256_mul(b, c)));
    if a == 0 {
        assert_eq!(gf256_inv(0), 0);
    } else {
        assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
    }
}

/// Verifies `decompress_lz77` never panics and strictly enforces BOTH `max_uncompressed_len` and
/// `MAX_EXPANSION_RATIO` (`16x`).
pub fn check_lz77_bounds(input: &[u8], max_uncompressed_len: usize) {
    if let Ok(out) = decompress_lz77(input, max_uncompressed_len) {
        assert!(out.len() <= max_uncompressed_len);
        assert!(out.len() <= input.len().saturating_mul(MAX_EXPANSION_RATIO));
    }
}

/// Verifies `XCRWAL02` frame round-trip and single-bit corruption rejection.
pub fn check_wal_frame_roundtrip_and_mac(seq: u64, epoch: u64, time_unix: u64, flip_idx: usize) {
    let rec = WalRecord::OpenSeal {
        epoch: EpochId(epoch),
        time_unix,
    };
    let mut buf = Vec::new();
    encode_wal_record_frame_into(&rec, seq, &mut buf).expect("valid OpenSeal encodes");
    let mut pos = 0usize;
    let (dec_seq, dec_rec) =
        decode_wal_record_frame(&buf, &mut pos).expect("encoded frame decodes cleanly");
    assert_eq!(dec_seq, seq);
    assert_eq!(dec_rec, rec);
    assert_eq!(pos, buf.len());

    // Any single-bit flip anywhere in the frame must be rejected.
    let idx = flip_idx % buf.len();
    buf[idx] ^= 0x01;
    let mut bad_pos = 0usize;
    assert!(decode_wal_record_frame(&buf, &mut bad_pos).is_err());
    assert_eq!(bad_pos, 0);
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;
    use xcr_state::disk_formats::decode_pending_wal_group_v2;

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_gf256_field_axioms_all_u8() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        check_gf256_field_axioms(a, b, c);
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn prove_lz77_decompress_output_and_ratio_bounds_8b() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        let max_out: usize = kani::any();
        kani::assume(len <= raw.len());
        kani::assume(max_out <= 256);
        check_lz77_bounds(&raw[..len], max_out);
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn prove_wal_frame_decode_no_panic_16b() {
        let raw: [u8; 16] = kani::any();
        let mut pos = 0usize;
        let _ = decode_wal_record_frame(&raw, &mut pos);
        let _ = decode_pending_wal_group_v2(&raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_codec::lz77::compress_lz77;
    use xcr_state::disk_formats::{
        SCRUB_SECTOR_BYTES, compute_raid6_stripe_pq, decode_pending_wal_group_v2,
        encode_pending_wal_group_v2, gf256_pow2, heal_raid6_stripe_dual,
        heal_raid6_stripe_single_p, heal_raid6_stripe_single_q,
    };

    #[test]
    fn exhaustive_gf256_axioms_and_raid6_dual_recovery() {
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                check_gf256_field_axioms(a, b, a ^ b);
            }
        }
        // All 16 stripe generator powers 2^0..2^15 are distinct and non-zero.
        let mut seen = [false; 256];
        for i in 0..16 {
            let g = gf256_pow2(i);
            assert_ne!(g, 0);
            assert!(!seen[g as usize]);
            seen[g as usize] = true;
        }

        // Verify RAID-6 single-P, single-Q, and dual-sector healing across all pairs in 4 sectors.
        let mut sectors = [[0u8; SCRUB_SECTOR_BYTES]; 4];
        for (s_idx, sec) in sectors.iter_mut().enumerate() {
            for (b_idx, byte) in sec.iter_mut().enumerate() {
                *byte = ((s_idx * 53 + b_idx * 17 + 7) & 0xff) as u8;
            }
        }
        let (p, q) = compute_raid6_stripe_pq(&sectors);
        for i in 0..4 {
            assert_eq!(heal_raid6_stripe_single_p(&sectors, &p, i), sectors[i]);
            assert_eq!(heal_raid6_stripe_single_q(&sectors, &q, i), sectors[i]);
            for j in (i + 1)..4 {
                let mut corrupted = sectors;
                corrupted[i].fill(0xAA);
                corrupted[j].fill(0x55);
                let (ri, rj) = heal_raid6_stripe_dual(&corrupted, &p, &q, i, j);
                assert_eq!(ri, sectors[i]);
                assert_eq!(rj, sectors[j]);
            }
        }
    }

    #[test]
    fn wal_frame_and_pending_v2_roundtrip_and_tamper() {
        for flip in 0..48 {
            check_wal_frame_roundtrip_and_mac(flip as u64 + 1, 42, 1_800_000_000, flip);
        }

        let pre_tail = *b"XCRWAL02";
        let group = b"atomic-group-payload";
        let mut enc = encode_pending_wal_group_v2(8, &pre_tail, group).expect("encodes");
        let dec = decode_pending_wal_group_v2(&enc).expect("decodes");
        assert_eq!(dec.len_before, 8);
        assert_eq!(dec.group, group);
        for i in 0..enc.len() {
            enc[i] ^= 0x80;
            assert!(decode_pending_wal_group_v2(&enc).is_err());
            enc[i] ^= 0x80;
        }
    }

    #[test]
    fn lz77_roundtrip_and_expansion_bomb_bounds() {
        // Highly repetitive payload triggers max-ratio enforcement when decompressed under small caps.
        let repetitive = vec![0x41u8; 4096];
        let comp = compress_lz77(&repetitive);
        // Check decompress respects exact cap and never exceeds 16x expansion.
        check_lz77_bounds(&comp, 4096);
        assert!(decompress_lz77(&comp, 4096).is_err()); // 4096 / comp.len() > 16x!

        // Normal compressible payloads within 16x round-trip bit-identically.
        let normal: Vec<u8> = (0..512)
            .map(|i| ((i * 7 + (i / 16)) & 0xff) as u8)
            .collect();
        let c = compress_lz77(&normal);
        let d = decompress_lz77(&c, normal.len()).expect("normal payload decompresses");
        assert_eq!(d, normal);

        // Adversarial single-byte and 3-byte token patterns never panic and respect bounds.
        for tag in 0u8..=255 {
            check_lz77_bounds(&[tag], 64);
            check_lz77_bounds(&[0x00, 0x41, tag, 0x00, 0x00], 64);
            check_lz77_bounds(&[0x00, 0x41, tag, 0xff, 0xff], 64);
        }
    }
}
