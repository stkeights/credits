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

//! Android: NativeActivity entry point, app-private storage, insets, the clipboard, the
//! Keystore, and the window flag that keeps the wallet out of screenshots.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use jni::objects::{JObject, JValue};
use jni::{JNIEnv, JavaVM};
use winit::event_loop::EventLoop;
use winit::platform::android::EventLoopBuilderExtAndroid;
use winit::platform::android::WindowExtAndroid;
use winit::platform::android::activity::{AndroidApp, WindowManagerFlags};
use winit::window::Window;
use xcr_mobile::runner::Wake;
use xcr_mobile::{Haptic, Insets, Platform};

struct Android {
    app: AndroidApp,
}

impl Platform for Android {
    fn data_dir(&self) -> PathBuf {
        // `getFilesDir()`: private to this app and removed on uninstall. Never fall back to a
        // shared or world-readable directory.
        self.app
            .internal_data_path()
            .expect("Android Context.getFilesDir() returned null")
    }

    fn safe_area(&self, window: &Window) -> Insets {
        // Combine winit's `content_rect()` with Android `WindowInsets` (`systemBars | ime`) so
        // the bottom inset reflects both the gesture/nav bar and the live soft keyboard height.
        let r = window.content_rect();
        let size = window.inner_size();
        let s = (window.scale_factor() as f32).max(1.0);
        let mut insets = if r.right > r.left && r.bottom > r.top {
            Insets {
                top: r.top.max(0) as f32 / s,
                left: r.left.max(0) as f32 / s,
                right: (size.width as i32 - r.right).max(0) as f32 / s,
                bottom: (size.height as i32 - r.bottom).max(0) as f32 / s,
            }
        } else {
            Insets::default()
        };
        if let Ok(Some(win_insets)) = query_window_insets_px(&self.app) {
            insets.top = insets.top.max(win_insets[0] as f32 / s);
            insets.bottom = insets.bottom.max(win_insets[1] as f32 / s);
            insets.left = insets.left.max(win_insets[2] as f32 / s);
            insets.right = insets.right.max(win_insets[3] as f32 / s);
        }
        insets
    }

    fn set_clipboard(&self, text: &str) {
        match set_clipboard(&self.app, text) {
            Ok(()) => schedule_clipboard_clear(self.app.clone(), text.to_owned()),
            Err(e) => log::warn!("clipboard: {e}"),
        }
    }

    fn get_clipboard(&self) -> Option<String> {
        get_clipboard(&self.app)
            .inspect_err(|e| log::warn!("clipboard: {e}"))
            .ok()
            .flatten()
    }

    fn backends(&self) -> xcr_mobile::runner::Backends {
        // Vulkan where it works, GLES on older or quirky drivers.
        xcr_mobile::runner::Backends::VULKAN | xcr_mobile::runner::Backends::GL
    }

    fn camera(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::Camera>> {
        Some(std::sync::Arc::new(
            crate::android_camera::AndroidCamera::new(self.app.clone()),
        ))
    }

    fn secure_store(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::SecureStore>> {
        Some(std::sync::Arc::new(crate::android_keystore::Keystore::new(
            self.app.clone(),
            self.data_dir(),
        )))
    }

    fn haptic(&self, haptic: Haptic) {
        if let Err(e) = perform_haptic(&self.app, haptic) {
            log::debug!("haptic: {e}");
        }
    }

    fn reduce_motion(&self) -> bool {
        query_reduce_motion(&self.app).unwrap_or(false)
    }

    fn text_scale(&self) -> f32 {
        query_font_scale(&self.app).unwrap_or(1.0).clamp(1.0, 2.0)
    }

    fn take_opened_link(&self) -> Option<String> {
        take_intent_uri(&self.app)
            .inspect_err(|e| log::warn!("deep link: {e}"))
            .ok()
            .flatten()
    }

    fn system_dark_mode(&self) -> Option<bool> {
        query_night_mode(&self.app).ok().flatten()
    }

    fn sync_status_bar(&self, _window: &Window, dark_bg: bool) {
        if let Err(e) = apply_system_bar_polarity(&self.app, dark_bg) {
            log::debug!("status bar polarity: {e}");
        }
    }

    fn local_utc_offset_secs(&self) -> Option<i32> {
        query_local_utc_offset_secs(&self.app).ok()
    }
}

/// Room for the local references one call creates (the Keystore path makes about two dozen).
/// JNI guarantees only 16 by default.
const LOCAL_REFS: i32 = 64;

/// Runs `f` in its own JNI local frame and leaves no Java exception pending.
///
/// Every `JObject` a JNI call returns is a local reference that lives until the native method
/// returns. `android_main` and the camera thread never return to Java, so without a frame
/// each clipboard copy or permission poll would leak its references until the table is full
/// and ART aborts the app. The frame frees them when `f` returns. An exception `f` left
/// behind is logged and cleared here, inside the frame: a thread must not call into JNI
/// again, or detach, with one pending.
pub(crate) fn in_frame<R>(
    env: &mut JNIEnv<'_>,
    f: impl FnOnce(&mut JNIEnv<'_>) -> jni::errors::Result<R>,
) -> jni::errors::Result<R> {
    env.with_local_frame(LOCAL_REFS, |env| {
        let out = f(env);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
        out
    })
}

/// Attaches this thread to the JVM and runs `f` with the Activity, inside [`in_frame`].
pub(crate) fn with_jni<R>(
    app: &AndroidApp,
    f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<R>,
) -> jni::errors::Result<R> {
    // SAFETY: `vm_as_ptr` is the process's live `JavaVM*`, valid for the life of the app.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }?;
    let mut env = vm.attach_current_thread()?;
    // SAFETY: `activity_as_ptr` is a global reference to the Activity that android-activity
    // keeps alive. `JObject` doesn't delete references on drop, so it is never freed here.
    #[allow(unsafe_code)]
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };
    in_frame(&mut env, |env| f(env, &activity))
}

/// `Context.getSystemService("clipboard")`, or `None` on a device without a clipboard.
fn clipboard_manager<'a>(
    env: &mut JNIEnv<'a>,
    activity: &JObject<'_>,
) -> jni::errors::Result<Option<JObject<'a>>> {
    let name = env.new_string("clipboard")?;
    let manager = env
        .call_method(
            activity,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&name)],
        )?
        .l()?;
    Ok((!manager.is_null()).then_some(manager))
}

/// `ClipboardManager.getPrimaryClip().getItemAt(0).coerceToText(activity).toString()`.
///
/// Called only when the person presses a Paste button (`App::take_paste_request`), never on its
/// own: the wallet doesn't look at the clipboard behind anyone's back.
fn get_clipboard(app: &AndroidApp) -> jni::errors::Result<Option<String>> {
    with_jni(app, |env, activity| {
        let Some(manager) = clipboard_manager(env, activity)? else {
            return Ok(None);
        };
        clip_text(env, activity, &manager)
    })
}

/// The primary clip's text, or `None` when there is none or Android won't show it to this app
/// (Android 10 and later hide the clipboard from apps in the background).
fn clip_text(
    env: &mut JNIEnv<'_>,
    activity: &JObject<'_>,
    manager: &JObject<'_>,
) -> jni::errors::Result<Option<String>> {
    let clip = env
        .call_method(
            manager,
            "getPrimaryClip",
            "()Landroid/content/ClipData;",
            &[],
        )?
        .l()?;
    if clip.is_null() {
        return Ok(None);
    }
    if env.call_method(&clip, "getItemCount", "()I", &[])?.i()? < 1 {
        return Ok(None);
    }
    let item = env
        .call_method(
            &clip,
            "getItemAt",
            "(I)Landroid/content/ClipData$Item;",
            &[JValue::Int(0)],
        )?
        .l()?;
    if item.is_null() {
        return Ok(None);
    }
    let text = env
        .call_method(
            &item,
            "coerceToText",
            "(Landroid/content/Context;)Ljava/lang/CharSequence;",
            &[JValue::Object(activity)],
        )?
        .l()?;
    if text.is_null() {
        return Ok(None);
    }
    let s = env
        .call_method(&text, "toString", "()Ljava/lang/String;", &[])?
        .l()?;
    if s.is_null() {
        return Ok(None);
    }
    let s: String = env.get_string(&s.into())?.into();
    Ok(Some(s))
}

/// How long a copy stays on the clipboard: long enough to switch apps and paste, short enough
/// that an address or payment link isn't still there for the next app opened that evening.
/// iOS gets the same through `UIPasteboardOptionExpirationDate`.
const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(60);
/// How long to keep trying when Android hides the clipboard from this app in the background.
const CLIPBOARD_CLEAR_GIVE_UP: Duration = Duration::from_secs(600);

/// Counts copies, so that only the newest copy's timer clears the clipboard.
static CLIPBOARD_COPIES: AtomicU64 = AtomicU64::new(0);

/// After [`CLIPBOARD_CLEAR_AFTER`], clears the clipboard if it still holds `text`. Something
/// the person copied since, here or in another app, is left alone.
fn schedule_clipboard_clear(app: AndroidApp, text: String) {
    let copy = CLIPBOARD_COPIES.fetch_add(1, Ordering::SeqCst) + 1;
    let spawned = std::thread::Builder::new()
        .name("clipboard-expiry".into())
        .spawn(move || {
            std::thread::sleep(CLIPBOARD_CLEAR_AFTER);
            let give_up = Instant::now() + CLIPBOARD_CLEAR_GIVE_UP;
            while CLIPBOARD_COPIES.load(Ordering::SeqCst) == copy {
                match clear_clipboard_if(&app, &text) {
                    Ok(true) => return,
                    Ok(false) if Instant::now() < give_up => {
                        std::thread::sleep(Duration::from_secs(5));
                    }
                    Ok(false) => return,
                    Err(e) => {
                        log::warn!("clipboard expiry: {e}");
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        log::warn!("clipboard expiry: {e}");
    }
}

/// Clears the clipboard if it holds `text`. `Ok(false)` when the clipboard can't be read right
/// now (the app is in the background on Android 10+), so the caller tries again later.
fn clear_clipboard_if(app: &AndroidApp, text: &str) -> jni::errors::Result<bool> {
    with_jni(app, |env, activity| {
        let Some(manager) = clipboard_manager(env, activity)? else {
            return Ok(true);
        };
        let sdk = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
            .i()?;
        match clip_text(env, activity, &manager)? {
            Some(current) if current == text => {
                if sdk >= 28 {
                    env.call_method(&manager, "clearPrimaryClip", "()V", &[])?;
                } else {
                    let empty = env.new_string("")?;
                    let clip = env
                        .call_static_method(
                            "android/content/ClipData",
                            "newPlainText",
                            "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
                            &[JValue::Object(&empty), JValue::Object(&empty)],
                        )?
                        .l()?;
                    env.call_method(
                        &manager,
                        "setPrimaryClip",
                        "(Landroid/content/ClipData;)V",
                        &[JValue::Object(&clip)],
                    )?;
                }
                Ok(true)
            }
            // Something else was copied since.
            Some(_) => Ok(true),
            // Before Android 10 an unreadable clipboard is an empty one. From 10 on it may be
            // hidden because the app is in the background, unless the app has the focus.
            None => Ok(sdk < 29
                || env
                    .call_method(activity, "hasWindowFocus", "()Z", &[])?
                    .z()?),
        }
    })
}

/// `ClipDescription.EXTRA_IS_SENSITIVE` (API 33). Older Android versions ignore the extra.
const EXTRA_IS_SENSITIVE: &str = "android.content.extra.IS_SENSITIVE";

/// `ClipboardManager.setPrimaryClip(ClipData.newPlainText("Credits", text))`, with the clip
/// marked sensitive.
///
/// Everything this wallet copies is marked, not just keys: the app can't tell Android which
/// copies are secret without getting it wrong one day, and a wallet's addresses, payment
/// codes and proofs are nobody else's business either. On Android 13 and later a sensitive
/// clip is hidden in the clipboard preview and kept out of keyboard clipboard suggestions.
fn set_clipboard(app: &AndroidApp, text: &str) -> jni::errors::Result<()> {
    with_jni(app, |env, activity| {
        let Some(manager) = clipboard_manager(env, activity)? else {
            return Ok(());
        };
        let label = env.new_string("Credits")?;
        let value = env.new_string(text)?;
        let clip = env
            .call_static_method(
                "android/content/ClipData",
                "newPlainText",
                "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
                &[JValue::Object(&label), JValue::Object(&value)],
            )?
            .l()?;
        // `clip.getDescription().setExtras(bundle)` with `bundle[EXTRA_IS_SENSITIVE] = true`.
        // `ClipDescription.setExtras` is API 24; this app's minimum is 26.
        let description = env
            .call_method(
                &clip,
                "getDescription",
                "()Landroid/content/ClipDescription;",
                &[],
            )?
            .l()?;
        let extras = env.new_object("android/os/PersistableBundle", "()V", &[])?;
        let key = env.new_string(EXTRA_IS_SENSITIVE)?;
        env.call_method(
            &extras,
            "putBoolean",
            "(Ljava/lang/String;Z)V",
            &[JValue::Object(&key), JValue::Bool(1)],
        )?;
        env.call_method(
            &description,
            "setExtras",
            "(Landroid/os/PersistableBundle;)V",
            &[JValue::Object(&extras)],
        )?;
        env.call_method(
            &manager,
            "setPrimaryClip",
            "(Landroid/content/ClipData;)V",
            &[JValue::Object(&clip)],
        )?;
        Ok(())
    })
}

/// Queries combined `[top, bottom, left, right]` insets in physical pixels for system bars + IME.
/// Uses `WindowInsets.getInsets(Type.systemBars() | Type.ime())` on API 30+ (including API 35)
/// and falls back to `getSystemWindowInset*()` on API 26–29.
fn query_window_insets_px(app: &AndroidApp) -> jni::errors::Result<Option<[i32; 4]>> {
    with_jni(app, |env, activity| {
        let win = env
            .call_method(activity, "getWindow", "()Landroid/view/Window;", &[])?
            .l()?;
        if win.is_null() {
            return Ok(None);
        }
        let decor = env
            .call_method(&win, "getDecorView", "()Landroid/view/View;", &[])?
            .l()?;
        if decor.is_null() {
            return Ok(None);
        }
        let wi = env
            .call_method(
                &decor,
                "getRootWindowInsets",
                "()Landroid/view/WindowInsets;",
                &[],
            )?
            .l()?;
        if wi.is_null() {
            return Ok(None);
        }
        let sdk = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
            .i()?;
        if sdk >= 30 {
            let sys_bars = env
                .call_static_method("android/view/WindowInsets$Type", "systemBars", "()I", &[])?
                .i()?;
            let ime = env
                .call_static_method("android/view/WindowInsets$Type", "ime", "()I", &[])?
                .i()?;
            let ins = env
                .call_method(
                    &wi,
                    "getInsets",
                    "(I)Landroid/graphics/Insets;",
                    &[JValue::Int(sys_bars | ime)],
                )?
                .l()?;
            if ins.is_null() {
                return Ok(None);
            }
            let top = env.get_field(&ins, "top", "I")?.i()?.max(0);
            let bottom = env.get_field(&ins, "bottom", "I")?.i()?.max(0);
            let left = env.get_field(&ins, "left", "I")?.i()?.max(0);
            let right = env.get_field(&ins, "right", "I")?.i()?.max(0);
            Ok(Some([top, bottom, left, right]))
        } else {
            let top = env
                .call_method(&wi, "getSystemWindowInsetTop", "()I", &[])?
                .i()?
                .max(0);
            let bottom = env
                .call_method(&wi, "getSystemWindowInsetBottom", "()I", &[])?
                .i()?
                .max(0);
            let left = env
                .call_method(&wi, "getSystemWindowInsetLeft", "()I", &[])?
                .i()?
                .max(0);
            let right = env
                .call_method(&wi, "getSystemWindowInsetRight", "()I", &[])?
                .i()?
                .max(0);
            Ok(Some([top, bottom, left, right]))
        }
    })
}

/// Reads and consumes an incoming `ACTION_VIEW` deep link (`xcr:` or `https://xcr-credits.com/pay#`)
/// from the Activity's current Intent.
fn take_intent_uri(app: &AndroidApp) -> jni::errors::Result<Option<String>> {
    with_jni(app, |env, activity| {
        let intent = env
            .call_method(activity, "getIntent", "()Landroid/content/Intent;", &[])?
            .l()?;
        if intent.is_null() {
            return Ok(None);
        }
        let action = env
            .call_method(&intent, "getAction", "()Ljava/lang/String;", &[])?
            .l()?;
        if action.is_null() {
            return Ok(None);
        }
        let action_str: String = env.get_string(&action.into())?.into();
        if action_str != "android.intent.action.VIEW" {
            return Ok(None);
        }
        let data_str = env
            .call_method(&intent, "getDataString", "()Ljava/lang/String;", &[])?
            .l()?;
        if data_str.is_null() {
            return Ok(None);
        }
        let uri: String = env.get_string(&data_str.into())?.into();
        // Clear the intent's data so returning from background doesn't replay the same link.
        let null_uri = JObject::null();
        let _ = env.call_method(
            &intent,
            "setData",
            "(Landroid/net/Uri;)Landroid/content/Intent;",
            &[JValue::Object(&null_uri)],
        );
        Ok((!uri.trim().is_empty()).then_some(uri))
    })
}

/// Queries `Configuration.uiMode & UI_MODE_NIGHT_MASK`: `Some(true)` for night, `Some(false)` for light.
fn query_night_mode(app: &AndroidApp) -> jni::errors::Result<Option<bool>> {
    const UI_MODE_NIGHT_MASK: i32 = 0x30;
    const UI_MODE_NIGHT_NO: i32 = 0x10;
    const UI_MODE_NIGHT_YES: i32 = 0x20;
    with_jni(app, |env, activity| {
        let res = env
            .call_method(
                activity,
                "getResources",
                "()Landroid/content/res/Resources;",
                &[],
            )?
            .l()?;
        if res.is_null() {
            return Ok(None);
        }
        let cfg = env
            .call_method(
                &res,
                "getConfiguration",
                "()Landroid/content/res/Configuration;",
                &[],
            )?
            .l()?;
        if cfg.is_null() {
            return Ok(None);
        }
        let ui_mode = env.get_field(&cfg, "uiMode", "I")?.i()?;
        match ui_mode & UI_MODE_NIGHT_MASK {
            UI_MODE_NIGHT_YES => Ok(Some(true)),
            UI_MODE_NIGHT_NO => Ok(Some(false)),
            _ => Ok(None),
        }
    })
}

/// Syncs Android status and navigation bar icon polarity with the active theme (`dark_bg = true`
/// → light icons on Smoked Gunmetal `#0C0E11`; `false` → dark icons on Mist Pewter `#E6E9EF`).
fn apply_system_bar_polarity(app: &AndroidApp, dark_bg: bool) -> jni::errors::Result<()> {
    // WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS (8) | APPEARANCE_LIGHT_NAVIGATION_BARS (16)
    const LIGHT_BARS_MASK: i32 = 8 | 16;
    // View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR (0x2000) | SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR (0x0010)
    const LEGACY_LIGHT_FLAGS: i32 = 0x2000 | 0x0010;
    let bar_color: i32 = if dark_bg {
        0xFF0C_0E11u32 as i32
    } else {
        0xFFE6_E9EFu32 as i32
    };
    with_jni(app, |env, activity| {
        let win = env
            .call_method(activity, "getWindow", "()Landroid/view/Window;", &[])?
            .l()?;
        if win.is_null() {
            return Ok(());
        }
        let _ = env.call_method(&win, "setStatusBarColor", "(I)V", &[JValue::Int(bar_color)]);
        let _ = env.call_method(
            &win,
            "setNavigationBarColor",
            "(I)V",
            &[JValue::Int(bar_color)],
        );
        let sdk = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
            .i()?;
        if sdk >= 30 {
            let ctrl = env
                .call_method(
                    &win,
                    "getInsetsController",
                    "()Landroid/view/WindowInsetsController;",
                    &[],
                )?
                .l()?;
            if !ctrl.is_null() {
                let appearance = if dark_bg { 0 } else { LIGHT_BARS_MASK };
                env.call_method(
                    &ctrl,
                    "setSystemBarsAppearance",
                    "(II)V",
                    &[JValue::Int(appearance), JValue::Int(LIGHT_BARS_MASK)],
                )?;
            }
        } else {
            let decor = env
                .call_method(&win, "getDecorView", "()Landroid/view/View;", &[])?
                .l()?;
            if !decor.is_null() {
                let cur = env
                    .call_method(&decor, "getSystemUiVisibility", "()I", &[])?
                    .i()?;
                let next = if dark_bg {
                    cur & !LEGACY_LIGHT_FLAGS
                } else {
                    cur | LEGACY_LIGHT_FLAGS
                };
                env.call_method(
                    &decor,
                    "setSystemUiVisibility",
                    "(I)V",
                    &[JValue::Int(next)],
                )?;
            }
        }
        Ok(())
    })
}

/// Triggers native Android haptic feedback (respecting the user's system haptic setting).
fn perform_haptic(app: &AndroidApp, haptic: Haptic) -> jni::errors::Result<()> {
    with_jni(app, |env, activity| {
        let win = env
            .call_method(activity, "getWindow", "()Landroid/view/Window;", &[])?
            .l()?;
        if win.is_null() {
            return Ok(());
        }
        let decor = env
            .call_method(&win, "getDecorView", "()Landroid/view/View;", &[])?
            .l()?;
        if decor.is_null() {
            return Ok(());
        }
        let sdk = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
            .i()?;
        // HapticFeedbackConstants: CLOCK_TICK=4, CONFIRM=16 (API 30+), VIRTUAL_KEY=1,
        // REJECT=17 (API 30+), LONG_PRESS=0.
        let code = match haptic {
            Haptic::Selection => 4,
            Haptic::Success => {
                if sdk >= 30 {
                    16
                } else {
                    1
                }
            }
            Haptic::Warning => {
                if sdk >= 30 {
                    17
                } else {
                    0
                }
            }
        };
        let _ = env.call_method(
            &decor,
            "performHapticFeedback",
            "(I)Z",
            &[JValue::Int(code)],
        )?;
        Ok(())
    })
}

/// Queries Android's "Remove animations" accessibility setting (`animator_duration_scale == 0`).
fn query_reduce_motion(app: &AndroidApp) -> jni::errors::Result<bool> {
    with_jni(app, |env, activity| {
        let resolver = env
            .call_method(
                activity,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )?
            .l()?;
        if resolver.is_null() {
            return Ok(false);
        }
        let key = env.new_string("animator_duration_scale")?;
        let scale = env
            .call_static_method(
                "android/provider/Settings$Global",
                "getFloat",
                "(Landroid/content/ContentResolver;Ljava/lang/String;F)F",
                &[
                    JValue::Object(&resolver),
                    JValue::Object(&key),
                    JValue::Float(1.0),
                ],
            )?
            .f()?;
        Ok(scale <= 0.0)
    })
}

/// Queries Android's system font scale (`Configuration.fontScale`).
fn query_font_scale(app: &AndroidApp) -> jni::errors::Result<f32> {
    with_jni(app, |env, activity| {
        let res = env
            .call_method(
                activity,
                "getResources",
                "()Landroid/content/res/Resources;",
                &[],
            )?
            .l()?;
        if res.is_null() {
            return Ok(1.0);
        }
        let cfg = env
            .call_method(
                &res,
                "getConfiguration",
                "()Landroid/content/res/Configuration;",
                &[],
            )?
            .l()?;
        if cfg.is_null() {
            return Ok(1.0);
        }
        let scale = env.get_field(&cfg, "fontScale", "F")?.f()?;
        Ok(if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        })
    })
}

/// Queries the device's current local UTC offset in seconds via `java.util.TimeZone.getDefault()`.
fn query_local_utc_offset_secs(app: &AndroidApp) -> jni::errors::Result<i32> {
    with_jni(app, |env, _activity| {
        let tz = env
            .call_static_method(
                "java/util/TimeZone",
                "getDefault",
                "()Ljava/util/TimeZone;",
                &[],
            )?
            .l()?;
        if tz.is_null() {
            return Ok(0);
        }
        let now_ms = env
            .call_static_method("java/lang/System", "currentTimeMillis", "()J", &[])?
            .j()?;
        let offset_ms = env
            .call_method(&tz, "getOffset", "(J)I", &[JValue::Long(now_ms)])?
            .i()?;
        Ok(offset_ms / 1000)
    })
}

/// Called by android-activity on its own thread once the NativeActivity starts.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("credits"),
    );
    xcr_mobile::licences::install_platform_notices(crate::SOURCE_URL, crate::ANDROID_LICENCES_TXT);
    // `FLAG_SECURE` on the whole window, for the life of the Activity: Android then refuses
    // screenshots and screen recording, shows a blank card in Recents, and keeps the window
    // off casts and other non-secure displays. A wallet shows recovery words, private keys and
    // balances on too many screens to switch it on one screen at a time. The NDK applies the
    // flag on the UI thread (`ANativeActivity_setWindowFlags`), so this is safe from here.
    app.set_window_flags(WindowManagerFlags::SECURE, WindowManagerFlags::empty());
    let event_loop = EventLoop::<Wake>::with_user_event()
        .with_android_app(app.clone())
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Android { app });
}
