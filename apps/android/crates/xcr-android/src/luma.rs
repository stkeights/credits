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

//! Copies the brightness (Y) plane of a camera image into a tightly packed greyscale frame.
//!
//! Every number here comes from the camera driver through `AImage`: the image size, how far
//! apart rows are (`rowStride`, usually wider than the image because rows are padded), how far
//! apart pixels are (`pixelStride`) and the plane's length. None of it is trusted. A frame is
//! only produced when every pixel it needs lies inside the plane the OS handed over; anything
//! else (a negative or zero size, a stride shorter than a row, a plane that ends early, sizes
//! whose product overflows) gives `None` rather than a read past the buffer or a panic on the
//! camera thread.
//!
//! This file has no `unsafe` and no Android types, so its tests run on any computer.

/// The longest side accepted. The scanner asks for 640×480; this leaves room for any real
/// sensor while refusing sizes only a broken driver would report.
pub(crate) const MAX_SIDE: usize = 8192;

/// The Y plane as `width * height` bytes, row by row with no padding.
///
/// `plane` must be exactly the slice the OS reported for the plane. The last row may stop at
/// its last pixel: drivers don't always pad it out to `row_stride`.
pub(crate) fn pack_luma(
    width: i32,
    height: i32,
    row_stride: i32,
    pixel_stride: i32,
    plane: &[u8],
) -> Option<(usize, usize, Vec<u8>)> {
    let width = usize::try_from(width).ok()?;
    let height = usize::try_from(height).ok()?;
    let row_stride = usize::try_from(row_stride).ok()?;
    let pixel_stride = usize::try_from(pixel_stride).ok()?;
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE || pixel_stride == 0 {
        return None;
    }
    // Bytes from a row's first pixel to its last, and from the plane's start to its last pixel.
    let row_span = (width - 1).checked_mul(pixel_stride)?.checked_add(1)?;
    if row_stride < row_span {
        return None;
    }
    let needed = (height - 1)
        .checked_mul(row_stride)?
        .checked_add(row_span)?;
    if plane.len() < needed {
        return None;
    }
    let mut out = Vec::with_capacity(width * height);
    for row in plane.chunks(row_stride).take(height) {
        let row = row.get(..row_span)?;
        if pixel_stride == 1 {
            out.extend_from_slice(row);
        } else {
            out.extend(row.iter().step_by(pixel_stride));
        }
    }
    (out.len() == width * height).then_some((width, height, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_rows_are_copied_without_their_padding() {
        // 3×2, rows 5 apart: two padding bytes (9) after each row.
        let plane = [1, 2, 3, 9, 9, 4, 5, 6, 9, 9];
        assert_eq!(
            pack_luma(3, 2, 5, 1, &plane),
            Some((3, 2, vec![1, 2, 3, 4, 5, 6]))
        );
        // The same when the driver leaves the last row unpadded.
        assert_eq!(
            pack_luma(3, 2, 5, 1, &plane[..8]),
            Some((3, 2, vec![1, 2, 3, 4, 5, 6]))
        );
        // One byte short of the last pixel.
        assert_eq!(pack_luma(3, 2, 5, 1, &plane[..7]), None);
    }

    #[test]
    fn interleaved_pixels_are_picked_by_their_stride() {
        // 3×2 with a pixel every 2 bytes (other samples marked 9), rows 7 apart.
        let plane = [1, 9, 2, 9, 3, 9, 9, 4, 9, 5, 9, 6];
        assert_eq!(
            pack_luma(3, 2, 7, 2, &plane),
            Some((3, 2, vec![1, 2, 3, 4, 5, 6]))
        );
        assert_eq!(pack_luma(3, 2, 7, 2, &plane[..11]), None);
        // Rows that would overlap: the stride is shorter than one row of pixels.
        assert_eq!(pack_luma(3, 2, 4, 2, &plane), None);
    }

    #[test]
    fn sizes_a_broken_driver_might_report_are_refused() {
        let plane = [0u8; 64];
        for (w, h, row, pixel) in [
            (0, 4, 4, 1),
            (4, 0, 4, 1),
            (-4, 4, 4, 1),
            (4, -4, 4, 1),
            (4, 4, -4, 1),
            (4, 4, 4, -1),
            (4, 4, 4, 0),
            (4, 4, 3, 1),
            (4, 4, 0, 1),
            (i32::MAX, 4, i32::MAX, 1),
            (4, i32::MAX, 4, 1),
            (i32::MAX, i32::MAX, i32::MAX, i32::MAX),
            (8193, 1, 8193, 1),
            (1, 8193, 1, 1),
            (640, 480, 640, 1),
        ] {
            assert_eq!(
                pack_luma(w, h, row, pixel, &plane),
                None,
                "{w}x{h} {row}/{pixel}"
            );
        }
        assert_eq!(pack_luma(1, 1, 0, 1, &[]), None);
        assert_eq!(pack_luma(1, 1, 1, 1, &[7]), Some((1, 1, vec![7])));
    }

    /// Every small size against every plane length: a frame exactly when all its pixels are
    /// inside the plane, each pixel read from where the strides say it is, and never a panic.
    #[test]
    fn a_frame_is_produced_only_when_every_pixel_is_inside_the_plane() {
        let plane: Vec<u8> = (0..=255u8).cycle().take(80).collect();
        for w in -1..6i32 {
            for h in -1..6i32 {
                for row in -1..10i32 {
                    for pixel in -1..4i32 {
                        for len in 0..plane.len() {
                            let got = pack_luma(w, h, row, pixel, &plane[..len]);
                            let fits = w > 0
                                && h > 0
                                && pixel > 0
                                && row > (w - 1) * pixel
                                && len as i32 > (h - 1) * row + (w - 1) * pixel;
                            assert_eq!(got.is_some(), fits, "{w}x{h} {row}/{pixel} len {len}");
                            if let Some((gw, gh, data)) = got {
                                assert_eq!((gw, gh), (w as usize, h as usize));
                                for y in 0..gh {
                                    for x in 0..gw {
                                        let at = y * row as usize + x * pixel as usize;
                                        assert_eq!(data[y * gw + x], plane[at]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
