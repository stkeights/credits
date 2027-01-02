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

//! **Credits UI (`xcr-ui`)**: the Credits design system for egui, shared by Credits Desktop
//! and Credits Mobile so the two apps can't drift apart. `docs/DESIGN.md` is the brief.
//!
//! - Tokens: [`Palette`] (light and dark colours), [`space`], [`radius`], [`motion`],
//!   elevation on [`Palette`], and [`Density`] for phone and desktop metrics.
//! - Type: [`TextRole`] (the type scale) and [`Weight`]. [`install_fonts`] embeds Credits Inter
//!   (Inter with tabular digits), JetBrains Mono and the Phosphor icons; [`BUNDLED_ASSETS`]
//!   carries their licences for the apps' open-source notices.
//! - Icons: [`Icon`], outline or filled ([`IconStyle`]).
//! - Components (`docs/DESIGN.md` §6), drawn with a [`Theme`]: [`BalanceCard`], [`StatTile`],
//!   [`Card`], [`ListRow`], [`ActivityRow`], [`Button`], [`SegmentedControl`], [`StatusChip`],
//!   [`Banner`], [`TextField`], [`AmountInput`], [`EmptyState`], skeletons, [`Stepper`],
//!   [`Toast`] and [`review_content`].
//! - Brand drawing: the [`gradient`], the [`logo`], [`qr`] codes and [`address_groups`].
//! - [`gallery`]: every component on one page; `tests/snapshots/gallery_*.png` are its renders
//!   and `cargo run -p xcr-ui --example gallery` opens it.
//!
//! # Examples
//!
//! Build a [`Theme`] from light/dark tokens, split an address into visual groups, and strip
//! BiDi/zero-width spoofing characters from untrusted display text:
//!
//! ```
//! use xcr_ui::{Density, Palette, Theme, address_chunks, sanitize_display};
//!
//! let theme = Theme::new(Palette::light(), Density::Desktop);
//! assert!(!theme.density.is_touch());
//! assert_eq!(
//!     address_chunks("address:abcd1234ef56"),
//!     ("address:", vec!["abcd", "1234", "ef56"])
//! );
//! assert_eq!(sanitize_display("Alice\u{202E}\u{200B}Bob"), "AliceBob");
//! ```
//!
//! # Post-Launch Change Impact: `[SAFE-LOCAL]`
//!
//! Pure egui design system (tokens, typography, icons, components, brand drawing); no consensus,
//! custody, storage, or wire ABI surface. Safe to evolve post-launch.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

#![forbid(unsafe_code)]

mod brand;
mod components;
mod fonts;
pub mod gallery;
mod icons;
mod notices;
mod tokens;
mod typography;

pub use brand::{
    GRADIENT_DIM, MARK_INNER, MARK_OUTER, MARK_STRETCH, QR_QUIET_MODULES, address_chunks,
    address_groups, gradient, gradient_circle, gradient_rounded, gradient_stops, lerp, logo, mark,
    paint_logo, paint_mark, qr, qr_with_mark, sanitize_display, token_color,
};
pub use components::{
    ActivityKind, ActivityRow, AmountInput, AmountInputResponse, Avatar, BalanceCard,
    BalanceCardResponse, Banner, BannerResponse, BottomSheet, BottomSheetResponse, Button,
    ButtonKind, Card, CardResponse, Change, CopyButton, CopyButtonResponse, Divider, EmptyState,
    HoldButton, HoldButtonResponse, KeyValueRow, ListRow, Modal, ModalResponse, ProgressBar,
    QuickAction, Review, SegmentedControl, Spinner, StatTile, StatusChip, Step, Stepper, Switch,
    TextField, Theme, Toast, ToastHost, ToastMessage, Trend, day_header, divider, icon_button,
    link_button, review_content, row_divider, section_header, sheet_handle, skeleton_block,
    skeleton_row, skeleton_text,
};
pub use fonts::{font_definitions, install_fonts};
pub use icons::{FAMILY_ICONS, FAMILY_ICONS_FILL, Icon, IconStyle};
pub use notices::{BUNDLED_ASSETS, BundledAsset};
pub use tokens::{
    ACCENT_CTA, BANNER_BLUE, BANNER_TEAL, BRAND_BLUE, BRAND_TEAL, Density, ON_ACCENT_CTA,
    ON_GRADIENT, Palette, Tone, motion, radius, space,
};
pub use typography::{FAMILY_MEDIUM, FAMILY_SEMIBOLD, TextRole, Weight, mono};

/// Pre-rendered 256x256 PNG Credits mark for window and taskbar icons (`xcr-desktop`).
pub const APP_ICON_256_PNG: &[u8] = include_bytes!("../assets/credits-256.png");

#[cfg(test)]
mod tests;
