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

use std::ffi::{CStr, c_char};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Once};

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{class, msg_send};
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
use xcr_mobile::{Haptic, Insets, Platform};

/// Live soft-keyboard bottom overlap in UIKit logical points (stored as `f32::to_bits()`).
static KEYBOARD_HEIGHT_BITS: AtomicU32 = AtomicU32::new(0);

#[allow(unsafe_code)]
unsafe extern "C" {
    fn UIAccessibilityIsReduceMotionEnabled() -> bool;
}

/// Objective-C / Swift AppDelegate & SceneDelegate entrypoint for `application(_:open:options:)`
/// and `application(_:continue:restorationHandler:)` (`xcr:` & `https://xcr-credits.com/pay#`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn xcr_ios_open_url(url_utf8: *const c_char) {
    if url_utf8.is_null() {
        return;
    }
    // SAFETY: Caller passes a valid NUL-terminated UTF-8 C string from `NSString.UTF8String`.
    let cstr = unsafe { CStr::from_ptr(url_utf8) };
    if let Ok(url) = cstr.to_str()
        && !url.trim().is_empty()
    {
        xcr_mobile::open_link(url);
    }
}

/// CoreGraphics `CGRect` layout matching `NSValue.CGRectValue` on 64-bit iOS (`arm64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CgRect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

/// How long copied text stays on the pasteboard: long enough to switch apps and paste, short
/// enough that an address or payment link isn't still there for the next app opened that
/// evening. Android clears its copies after the same time.
const CLIPBOARD_SECS: f64 = 60.0;

/// The uniform type identifier for plain text (`UTTypeUTF8PlainText`), which is what
/// `UIPasteboard.string` reads and writes.
const PLAIN_TEXT_UTI: &str = "public.utf8-plain-text";

/// Minimal `log::Log` backend for iOS forwarding `error!`, `warn!`, and `info!` to `stderr`
/// (captured by Xcode console and device logs) so runtime diagnostics are never silently dropped.
struct IosLogger;

impl log::Log for IosLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(
                err,
                "[credits {} {}] {}",
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

static IOS_LOGGER: IosLogger = IosLogger;
static IOS_LOGGER_INIT: Once = Once::new();

fn init_ios_logger() {
    IOS_LOGGER_INIT.call_once(|| {
        if log::set_logger(&IOS_LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Info);
        }
    });
}

struct Ios;

/// Marks `dir` as excluded from iCloud / iTunes backups (`NSURLIsExcludedFromBackupKey = true`)
/// and hardware-encrypted while the iPhone is locked (`NSFileProtectionComplete`), so `wallet.dat`
/// and swap secrets never leave the device in backups or remain readable while locked.
fn protect_data_dir(dir: &Path) {
    init_ios_logger();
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
        // winit reports `UIView.safeAreaInsets` as the window's inner rectangle; merge the live
        // soft keyboard height observed via `UIKeyboardWillChangeFrameNotification`.
        let mut insets = insets_from_inner_rect(window);
        let kb = f32::from_bits(KEYBOARD_HEIGHT_BITS.load(Ordering::Relaxed));
        if kb.is_finite() && kb > 0.0 {
            insets.bottom = insets.bottom.max(kb);
        }
        insets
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

    fn watch_keyboard(&self, changed: Arc<dyn Fn() + Send + Sync>) {
        let on_change = Arc::clone(&changed);
        let change_block = RcBlock::new(move |notif: NonNull<NSNotification>| {
            let kb_h = keyboard_overlap_from_notification(notif);
            KEYBOARD_HEIGHT_BITS.store(kb_h.to_bits(), Ordering::Relaxed);
            on_change();
        });
        let hide_block = RcBlock::new(move |_notif: NonNull<NSNotification>| {
            KEYBOARD_HEIGHT_BITS.store(0.0f32.to_bits(), Ordering::Relaxed);
            changed();
        });
        let launch_block = RcBlock::new(move |notif: NonNull<NSNotification>| {
            forward_launch_url_from_notification(notif);
        });
        // SAFETY: `NSNotificationCenter.defaultCenter` is thread-safe; UIKit posts these
        // standard notifications on the main thread. Tokens are retained for app lifetime.
        #[allow(unsafe_code)]
        unsafe {
            let center = NSNotificationCenter::defaultCenter();
            let change_name = NSString::from_str("UIKeyboardWillChangeFrameNotification");
            let hide_name = NSString::from_str("UIKeyboardWillHideNotification");
            let launch_name = NSString::from_str("UIApplicationDidFinishLaunchingNotification");
            let obs1 = center.addObserverForName_object_queue_usingBlock(
                Some(&change_name),
                None,
                None,
                &change_block,
            );
            let obs2 = center.addObserverForName_object_queue_usingBlock(
                Some(&hide_name),
                None,
                None,
                &hide_block,
            );
            let obs3 = center.addObserverForName_object_queue_usingBlock(
                Some(&launch_name),
                None,
                None,
                &launch_block,
            );
            std::mem::forget(obs1);
            std::mem::forget(obs2);
            std::mem::forget(obs3);
        }
    }

    fn haptic(&self, haptic: Haptic) {
        play_ios_haptic(haptic);
    }

    fn reduce_motion(&self) -> bool {
        // SAFETY: `UIAccessibilityIsReduceMotionEnabled` is a standard C UIKit query.
        #[allow(unsafe_code)]
        unsafe {
            UIAccessibilityIsReduceMotionEnabled()
        }
    }

    fn text_scale(&self) -> f32 {
        query_dynamic_type_scale().clamp(1.0, 2.0)
    }

    fn sync_status_bar(&self, _window: &Window, dark_bg: bool) {
        apply_ios_status_bar_style(dark_bg);
    }

    fn local_utc_offset_secs(&self) -> Option<i32> {
        query_ios_utc_offset_secs()
    }
}

/// Computes the vertical keyboard overlap (in UIKit logical points) from a
/// `UIKeyboardWillChangeFrameNotification`.
#[allow(unsafe_code, deprecated)]
fn keyboard_overlap_from_notification(notif: NonNull<NSNotification>) -> f32 {
    let Some(mtm) = MainThreadMarker::new() else {
        return 0.0;
    };
    // SAFETY: `notif` is a live `NSNotification` delivered by `NSNotificationCenter` on the main
    // thread (`mtm`), and all selectors (`userInfo`, `objectForKey:`, `CGRectValue`, `bounds`)
    // match UIKit's documented keyboard frame notification schema; null pointers are checked.
    unsafe {
        let user_info: *mut AnyObject = msg_send![notif.as_ref(), userInfo];
        if user_info.is_null() {
            return 0.0;
        }
        let key = NSString::from_str("UIKeyboardFrameEndUserInfoKey");
        let val: *mut AnyObject = msg_send![user_info, objectForKey: &*key];
        if val.is_null() {
            return 0.0;
        }
        let frame: CgRect = msg_send![val, CGRectValue];
        let screen_bounds: CgRect = msg_send![&UIScreen::mainScreen(mtm), bounds];
        let overlap = (screen_bounds.height - frame.y).max(0.0).min(frame.height);
        if overlap.is_finite() {
            overlap as f32
        } else {
            0.0
        }
    }
}

/// Extracts any cold-launch `xcr:` URL or Universal Link (`NSUserActivity.webpageURL`) from
/// `UIApplicationDidFinishLaunchingNotification.userInfo` and forwards it to `xcr_mobile::open_link`.
#[allow(unsafe_code)]
fn forward_launch_url_from_notification(notif: NonNull<NSNotification>) {
    // SAFETY: `notif` is a live `NSNotification` from `NSNotificationCenter`; all Objective-C
    // message sends match Foundation/UIKit signatures and every returned pointer is null-checked.
    unsafe {
        let user_info: *mut AnyObject = msg_send![notif.as_ref(), userInfo];
        if user_info.is_null() {
            return;
        }
        let url_key = NSString::from_str("UIApplicationLaunchOptionsURLKey");
        let url_obj: *mut AnyObject = msg_send![user_info, objectForKey: &*url_key];
        if !url_obj.is_null() {
            let abs_str: *mut NSString = msg_send![url_obj, absoluteString];
            if !abs_str.is_null() {
                xcr_mobile::open_link(&(*abs_str).to_string());
                return;
            }
        }
        let ua_dict_key = NSString::from_str("UIApplicationLaunchOptionsUserActivityDictionaryKey");
        let ua_dict: *mut AnyObject = msg_send![user_info, objectForKey: &*ua_dict_key];
        if !ua_dict.is_null() {
            let ua_key = NSString::from_str("UIApplicationLaunchOptionsUserActivityKey");
            let ua_obj: *mut AnyObject = msg_send![ua_dict, objectForKey: &*ua_key];
            if !ua_obj.is_null() {
                let web_url: *mut AnyObject = msg_send![ua_obj, webpageURL];
                if !web_url.is_null() {
                    let abs_str: *mut NSString = msg_send![web_url, absoluteString];
                    if !abs_str.is_null() {
                        xcr_mobile::open_link(&(*abs_str).to_string());
                    }
                }
            }
        }
    }
}

/// Plays a native UIKit haptic via `UISelectionFeedbackGenerator` / `UINotificationFeedbackGenerator`.
#[allow(unsafe_code)]
fn play_ios_haptic(haptic: Haptic) {
    if MainThreadMarker::new().is_none() {
        return;
    }
    // SAFETY: UIKit feedback generators are instantiated and triggered on the main thread
    // (verified by `MainThreadMarker::new()`), null-checked, and balanced with `release`.
    unsafe {
        match haptic {
            Haptic::Selection => {
                if let Some(cls) = AnyClass::get("UISelectionFeedbackGenerator") {
                    let feedback: *mut AnyObject = msg_send![cls, new];
                    if !feedback.is_null() {
                        let _: () = msg_send![feedback, selectionChanged];
                        let _: () = msg_send![feedback, release];
                    }
                }
            }
            Haptic::Success | Haptic::Warning => {
                if let Some(cls) = AnyClass::get("UINotificationFeedbackGenerator") {
                    let feedback: *mut AnyObject = msg_send![cls, new];
                    if !feedback.is_null() {
                        // UINotificationFeedbackTypeSuccess = 0, Warning = 1.
                        let kind: isize = match haptic {
                            Haptic::Success => 0,
                            _ => 1,
                        };
                        let _: () = msg_send![feedback, notificationOccurred: kind];
                        let _: () = msg_send![feedback, release];
                    }
                }
            }
        }
    }
}

/// Maps `UIApplication.sharedApplication.preferredContentSizeCategory` to Apple's Dynamic Type
/// scale factor (default `Large` = 1.0, up to `AccessibilityExtraExtraExtraLarge` = 2.0).
#[allow(unsafe_code)]
fn query_dynamic_type_scale() -> f32 {
    if MainThreadMarker::new().is_none() {
        return 1.0;
    }
    // SAFETY: `UIApplication.sharedApplication.preferredContentSizeCategory` is read on the
    // UIKit main thread (verified by `MainThreadMarker::new()`) with null checks on every step.
    unsafe {
        let Some(app_cls) = AnyClass::get("UIApplication") else {
            return 1.0;
        };
        let app: *mut AnyObject = msg_send![app_cls, sharedApplication];
        if app.is_null() {
            return 1.0;
        }
        let cat: *mut NSString = msg_send![app, preferredContentSizeCategory];
        if cat.is_null() {
            return 1.0;
        }
        match (*cat).to_string().as_str() {
            "UICTContentSizeCategoryXL" => 1.12,
            "UICTContentSizeCategoryXXL" => 1.24,
            "UICTContentSizeCategoryXXXL" => 1.35,
            "UICTContentSizeCategoryAccessibilityM" => 1.50,
            "UICTContentSizeCategoryAccessibilityL" => 1.65,
            "UICTContentSizeCategoryAccessibilityXL" => 1.80,
            "UICTContentSizeCategoryAccessibilityXXL" => 1.90,
            "UICTContentSizeCategoryAccessibilityXXXL" => 2.00,
            _ => 1.0,
        }
    }
}

/// Syncs iOS window interface style & status-bar polarity (`dark_bg = true` → dark style / light
/// status-bar icons on Smoked Gunmetal; `false` → light style / dark icons on Mist Pewter).
#[allow(unsafe_code)]
fn apply_ios_status_bar_style(dark_bg: bool) {
    if MainThreadMarker::new().is_none() {
        return;
    }
    // UIUserInterfaceStyleLight = 1, UIUserInterfaceStyleDark = 2.
    let style: isize = if dark_bg { 2 } else { 1 };
    // SAFETY: `UIApplication.sharedApplication.windows` and each window's `rootViewController`
    // are accessed on the UIKit main thread (verified above) with bounds and null checks.
    unsafe {
        let Some(app_cls) = AnyClass::get("UIApplication") else {
            return;
        };
        let app: *mut AnyObject = msg_send![app_cls, sharedApplication];
        if app.is_null() {
            return;
        }
        let windows: *mut NSArray<AnyObject> = msg_send![app, windows];
        if windows.is_null() {
            return;
        }
        let count = (*windows).len();
        for i in 0..count {
            let win = (*windows).objectAtIndex(i);
            let _: () = msg_send![&*win, setOverrideUserInterfaceStyle: style];
            let vc: *mut AnyObject = msg_send![&*win, rootViewController];
            if !vc.is_null() {
                let _: () = msg_send![vc, setNeedsStatusBarAppearanceUpdate];
            }
        }
    }
}

/// Queries the device's local UTC offset in seconds via `NSTimeZone.localTimeZone.secondsFromGMT`.
#[allow(unsafe_code)]
fn query_ios_utc_offset_secs() -> Option<i32> {
    // SAFETY: `NSTimeZone.localTimeZone` is thread-safe in Foundation; returned pointer is
    // null-checked before querying `secondsFromGMT`.
    unsafe {
        let tz_cls = class!(NSTimeZone);
        let tz: *mut AnyObject = msg_send![tz_cls, localTimeZone];
        if tz.is_null() {
            return None;
        }
        let secs: isize = msg_send![tz, secondsFromGMT];
        i32::try_from(secs).ok()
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
    init_ios_logger();
    let event_loop = EventLoop::<Wake>::with_user_event()
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Ios);
}
