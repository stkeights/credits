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

//! Shared phone-sized preview window for developing and testing `xcr-ios` and `xcr-android`
//! on Windows, macOS, and Linux without duplicating preview platform code across repositories.
//! Demo, biometric and camera bypasses are compiled only for debug builds.

use std::path::PathBuf;
use std::sync::Arc;

use winit::dpi::LogicalSize;
use winit::event_loop::EventLoop;
use winit::window::{Window, WindowAttributes};

use crate::Platform;
use crate::core::{Biometric, Camera, SecureStore};
use crate::runner::Wake;

/// Environment bypasses for the demo wallet, biometric store and camera.
///
/// The names are string literals only inside this module, so a release build (desktop
/// preview or a device `.ipa` / `.apk` / `.aab`) does not contain the branches.
#[cfg(all(debug_assertions, feature = "desktop-preview"))]
mod debug_bypass {
    use std::sync::Arc;

    use crate::core::{Biometric, Camera, MemoryStore, SecureStore, StillCamera};

    pub(super) fn demo() -> bool {
        std::env::var("XCR_MOBILE_DEMO").is_ok_and(|v| v == "1")
    }

    /// `XCR_MOBILE_FAKE_FACE_ID=1` or `XCR_MOBILE_FAKE_BIOMETRIC=1` selects an in-memory store
    /// that reports `kind` (`FaceId` for iOS, `Device` for Android).
    pub(super) fn secure_store(kind: Biometric) -> Option<Arc<dyn SecureStore>> {
        let enabled = std::env::var("XCR_MOBILE_FAKE_FACE_ID").is_ok_and(|v| v == "1")
            || std::env::var("XCR_MOBILE_FAKE_BIOMETRIC").is_ok_and(|v| v == "1");
        enabled.then(|| Arc::new(MemoryStore::new(Some(kind))) as Arc<dyn SecureStore>)
    }

    /// `XCR_MOBILE_FAKE_CAMERA=<text>` shows a QR code of `<text>` to the scanner.
    pub(super) fn camera() -> Option<Arc<dyn Camera>> {
        let text = std::env::var("XCR_MOBILE_FAKE_CAMERA")
            .ok()
            .filter(|t| !t.is_empty())?;
        let cam = StillCamera::showing_qr(&text)?;
        Some(Arc::new(cam))
    }
}

struct DesktopPreview {
    window_title: &'static str,
    data_subdir: &'static str,
    /// Kind reported by the debug fake biometric store. Release builds never read it.
    #[cfg_attr(
        not(all(debug_assertions, feature = "desktop-preview")),
        allow(dead_code)
    )]
    fake_biometric: Biometric,
}

impl Platform for DesktopPreview {
    fn data_dir(&self) -> PathBuf {
        if let Ok(dir) = std::env::var("XCR_MOBILE_DATA_DIR")
            && !dir.is_empty()
        {
            return PathBuf::from(dir);
        }
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("Credits").join(self.data_subdir)
    }

    fn demo(&self) -> bool {
        #[cfg(all(debug_assertions, feature = "desktop-preview"))]
        {
            debug_bypass::demo()
        }
        #[cfg(not(all(debug_assertions, feature = "desktop-preview")))]
        {
            false
        }
    }

    fn get_clipboard(&self) -> Option<String> {
        arboard::Clipboard::new().ok()?.get_text().ok()
    }

    /// In-memory biometric store for debug desktop previews. Release builds return `None`
    /// and do not read the environment.
    fn secure_store(&self) -> Option<Arc<dyn SecureStore>> {
        #[cfg(all(debug_assertions, feature = "desktop-preview"))]
        {
            debug_bypass::secure_store(self.fake_biometric)
        }
        #[cfg(not(all(debug_assertions, feature = "desktop-preview")))]
        {
            None
        }
    }

    /// Still camera for debug desktop previews. Release builds return `None` and do not
    /// read the environment.
    fn camera(&self) -> Option<Arc<dyn Camera>> {
        #[cfg(all(debug_assertions, feature = "desktop-preview"))]
        {
            debug_bypass::camera()
        }
        #[cfg(not(all(debug_assertions, feature = "desktop-preview")))]
        {
            None
        }
    }

    fn text_scale(&self) -> f32 {
        std::env::var("XCR_MOBILE_TEXT_SCALE")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|s| s.is_finite())
            .unwrap_or(1.0)
    }

    fn reduce_motion(&self) -> bool {
        std::env::var("XCR_MOBILE_REDUCE_MOTION").is_ok_and(|v| v == "1")
    }

    fn window_attributes(&self) -> WindowAttributes {
        Window::default_attributes()
            .with_title(self.window_title)
            .with_inner_size(LogicalSize::new(400.0, 860.0))
            .with_min_inner_size(LogicalSize::new(320.0, 560.0))
    }
}

/// Runs the phone-sized desktop preview window for an app repository (`xcr-ios` or `xcr-android`).
pub fn run_desktop_preview(
    window_title: &'static str,
    data_subdir: &'static str,
    fake_biometric: Biometric,
) {
    let event_loop = EventLoop::<Wake>::with_user_event()
        .build()
        .expect("create event loop");
    // `XCR_MOBILE_OPEN_LINK=<link>` opens a payment link at start, as a tapped tag or the
    // camera app would on a phone.
    if let Ok(link) = std::env::var("XCR_MOBILE_OPEN_LINK")
        && !link.is_empty()
    {
        crate::open_link(&link);
    }
    crate::run(
        event_loop,
        DesktopPreview {
            window_title,
            data_subdir,
            fake_biometric,
        },
    );
}
