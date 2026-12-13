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

//! iOS: UIKit app via winit, sandboxed storage, safe-area insets, the pasteboard and the
//! Keychain.

use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Arc;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_foundation::{
    MainThreadMarker, NSArray, NSDate, NSDictionary, NSFileManager, NSFileProtectionComplete,
    NSFileProtectionKey, NSNotification, NSNotificationCenter, NSNumber, NSString, NSURL,
    NSURLIsExcludedFromBackupKey,
};
use objc2_ui_kit::{
    UIPasteboard, UIPasteboardOptionExpirationDate, UIPasteboardOptionLocalOnly, UIScreen,
    UIScreenCapturedDidChangeNotification,
};
use winit::event_loop::EventLoop;
use winit::window::Window;
use xcr_mobile::runner::{Wake, insets_from_inner_rect};
use xcr_mobile::{Insets, Platform};

/// How long copied text stays on the pasteboard: long enough to switch apps and paste, short
/// enough that an address or payment link isn't still there for the next app opened that
/// evening. Android clears its copies after the same time.
const CLIPBOARD_SECS: f64 = 60.0;

/// The uniform type identifier for plain text (`UTTypeUTF8PlainText`), which is what
/// `UIPasteboard.string` reads and writes.
const PLAIN_TEXT_UTI: &str = "public.utf8-plain-text";

struct Ios;

/// Marks `dir` as excluded from iCloud / iTunes backups (`NSURLIsExcludedFromBackupKey = true`)
/// and hardware-encrypted while the iPhone is locked (`NSFileProtectionComplete`), so `wallet.dat`
/// and swap secrets never leave the device in backups or remain readable while locked.
fn protect_data_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let ns_path = NSString::from_str(&dir.to_string_lossy());
    let yes: Retained<AnyObject> = Retained::into_super(Retained::into_super(
        Retained::into_super(NSNumber::numberWithBool(true)),
    ));
    // SAFETY: `NSURL`, `NSFileManager`, and the Foundation resource/protection keys are
    // thread-safe standard APIs; `yes` is an `NSNumber` boolean as required by
    // `NSURLIsExcludedFromBackupKey`, and `NSFileProtectionComplete` is a constant `NSString`.
    #[allow(unsafe_code)]
    unsafe {
        let url = NSURL::fileURLWithPath_isDirectory(&ns_path, true);
        if let Err(err) =
            url.setResourceValue_forKey_error(Some(&*yes), NSURLIsExcludedFromBackupKey)
        {
            log::warn!("iOS: couldn't exclude data dir from backup: {err:?}");
        }
        let complete: Retained<AnyObject> = Retained::into_super(Retained::into_super(
            NSString::from_str(&NSFileProtectionComplete.to_string()),
        ));
        let attrs =
            NSDictionary::<NSString, AnyObject>::from_vec(&[NSFileProtectionKey], vec![complete]);
        if let Err(err) =
            NSFileManager::defaultManager().setAttributes_ofItemAtPath_error(&attrs, &ns_path)
        {
            log::warn!("iOS: couldn't set NSFileProtectionComplete on data dir: {err:?}");
        }
    }
}

impl Platform for Ios {
    fn data_dir(&self) -> PathBuf {
        // `HOME` is the app's sandbox container. Application Support is private to the app
        // and isn't shown in the Files app.
        let dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Library")
            .join("Application Support")
            .join("Credits");
        protect_data_dir(&dir);
        dir
    }

    fn safe_area(&self, window: &Window) -> Insets {
        // winit reports `UIView.safeAreaInsets` as the window's inner rectangle.
        insets_from_inner_rect(window)
    }

    /// Copies `text` so that it stays on this device and doesn't stay for long.
    ///
    /// Everything the wallet copies is treated this way, not just keys: the app can't tell
    /// iOS which copies are secret without getting it wrong one day, and a wallet's addresses,
    /// payment codes and proofs are nobody else's business either.
    ///
    /// - `UIPasteboardOptionLocalOnly`: the text is not sent to the person's other Apple
    ///   devices through Universal Clipboard (Handoff).
    /// - `UIPasteboardOptionExpirationDate`: iOS removes it after [`CLIPBOARD_SECS`].
    fn set_clipboard(&self, text: &str) {
        let text: Retained<AnyObject> =
            Retained::into_super(Retained::into_super(NSString::from_str(text)));
        let plain_text = NSString::from_str(PLAIN_TEXT_UTI);
        let item = NSDictionary::<NSString, AnyObject>::from_vec(&[&*plain_text], vec![text]);
        let items = NSArray::from_vec(vec![item]);
        let yes: Retained<AnyObject> = Retained::into_super(Retained::into_super(
            Retained::into_super(NSNumber::numberWithBool(true)),
        ));
        // SAFETY: `NSDate` class methods and the pasteboard may be used from any thread. The
        // two option keys are constant `NSString`s exported by UIKit. Each key is paired with
        // the value type UIKit documents for it: an `NSNumber` boolean and an `NSDate`.
        #[allow(unsafe_code)]
        unsafe {
            let expires: Retained<AnyObject> = Retained::into_super(Retained::into_super(
                NSDate::dateWithTimeIntervalSinceNow(CLIPBOARD_SECS),
            ));
            let options = NSDictionary::<NSString, AnyObject>::from_vec(
                &[
                    UIPasteboardOptionLocalOnly,
                    UIPasteboardOptionExpirationDate,
                ],
                vec![yes, expires],
            );
            UIPasteboard::generalPasteboard().setItems_options(&items, &options);
        }
    }

    fn get_clipboard(&self) -> Option<String> {
        // SAFETY: `generalPasteboard` and `string` may be called from any thread; the returned
        // NSString is retained for the duration of the copy.
        #[allow(unsafe_code)]
        let s = unsafe { UIPasteboard::generalPasteboard().string() };
        s.map(|s| s.to_string())
    }

    fn backends(&self) -> xcr_mobile::runner::Backends {
        xcr_mobile::runner::Backends::METAL
    }

    fn secure_store(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::SecureStore>> {
        Some(std::sync::Arc::new(crate::ios_keychain::Keychain))
    }

    fn camera(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::Camera>> {
        Some(std::sync::Arc::new(crate::ios_camera::IosCamera::new()))
    }

    fn screen_captured(&self) -> bool {
        is_screen_captured()
    }

    fn watch_screen_capture(&self, changed: Arc<dyn Fn() + Send + Sync>) {
        let block = RcBlock::new(move |_notif: NonNull<NSNotification>| {
            changed();
        });
        // SAFETY: `NSNotificationCenter.defaultCenter` is thread-safe and
        // `UIScreenCapturedDidChangeNotification` is a static UIKit notification name.
        // The returned observer token is kept alive for the process lifetime so recording
        // or AirPlay mirroring immediately triggers the capture cover even while idle.
        #[allow(unsafe_code)]
        unsafe {
            let center = NSNotificationCenter::defaultCenter();
            let observer = center.addObserverForName_object_queue_usingBlock(
                Some(UIScreenCapturedDidChangeNotification),
                None,
                None,
                &block,
            );
            std::mem::forget(observer);
        }
    }
}

/// Queries `UIScreen.mainScreen.isCaptured` (and any secondary `UIScreen.screens`) on the UIKit
/// main thread so `MobileApp` hides recovery words, keys, and balances while screen recording or
/// AirPlay mirroring is active.
#[allow(unsafe_code, deprecated)]
pub fn is_screen_captured() -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    // SAFETY: `mtm` proves we are on the UIKit main thread; `mainScreen`, `screens`, and
    // `isCaptured` are standard read-only `UIScreen` properties.
    unsafe {
        if UIScreen::mainScreen(mtm).isCaptured() {
            return true;
        }
        let screens = UIScreen::screens(mtm);
        let count = screens.len();
        (0..count).any(|i| screens.objectAtIndex(i).isCaptured())
    }
}

pub fn start() {
    let event_loop = EventLoop::<Wake>::with_user_event()
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Ios);
}
