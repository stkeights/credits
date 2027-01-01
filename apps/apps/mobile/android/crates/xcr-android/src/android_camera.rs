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

//! Android camera for QR scanning: the NDK Camera2 API (`libcamera2ndk`) streaming 640×480
//! YUV frames into an `AImageReader`. Only the Y (brightness) plane is used.
//!
//! Everything native is created, used and torn down on one thread per scan, so no NDK object
//! crosses threads. Camera permission is asked for over JNI (`Activity.requestPermissions`);
//! NativeActivity can't receive the answer, so the thread polls `checkSelfPermission`.
//!
//! Compile-checked only: this hasn't run on a device yet.

use std::ffi::{CStr, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use jni::JNIEnv;
use jni::objects::{JObject, JValue};
use ndk::media::image_reader::{AcquireResult, ImageFormat, ImageReader};
use ndk_sys as ffi;
use winit::platform::android::activity::AndroidApp;
use xcr_mobile::core::{Camera, CameraEvents, GrayFrame};

use crate::android::{in_frame, with_jni};
use crate::luma::pack_luma;

// `libcamera2ndk.so` isn't linked by ndk-sys.
#[allow(unsafe_code)]
#[link(name = "camera2ndk")]
unsafe extern "C" {}

const WIDTH: i32 = 640;
const HEIGHT: i32 = 480;
const PERMISSION: &str = "android.permission.CAMERA";
const DENIED: &str =
    "Camera access is off. Allow it in Settings › Apps › Credits › Permissions, then try again.";

pub struct AndroidCamera {
    app: AndroidApp,
    stop: Mutex<Option<mpsc::Sender<()>>>,
}

impl AndroidCamera {
    pub fn new(app: AndroidApp) -> Self {
        Self {
            app,
            stop: Mutex::new(None),
        }
    }
}

impl Camera for AndroidCamera {
    fn start(&self, events: CameraEvents) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        if let Some(old) = self
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(tx)
        {
            let _ = old.send(());
        }
        let app = self.app.clone();
        thread::Builder::new()
            .name("xcr-camera".into())
            .spawn(move || {
                if let Err(msg) = run(&app, &events, &rx) {
                    (events.error)(msg);
                }
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn stop(&self) {
        if let Some(tx) = self
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(());
        }
    }
}

/// Waits for permission, streams until `stop` fires, then releases the camera.
fn run(app: &AndroidApp, events: &CameraEvents, stop: &mpsc::Receiver<()>) -> Result<(), String> {
    if !camera_permission(app, stop)? {
        return Ok(()); // stopped while waiting
    }
    // SAFETY: every pointer below comes from the NDK call before it, is checked for success,
    // and is released exactly once in `Session::drop`, on this same thread.
    #[allow(unsafe_code)]
    let session = unsafe { Session::open(events)? };
    // Block until the scanner stops us (code found, Cancel, or app closing).
    let _ = stop.recv();
    drop(session);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Permission
// ---------------------------------------------------------------------------------------------

/// `Activity.checkSelfPermission(CAMERA) == PERMISSION_GRANTED`.
fn granted(env: &mut JNIEnv<'_>, activity: &JObject<'_>) -> jni::errors::Result<bool> {
    let p = env.new_string(PERMISSION)?;
    let r = env
        .call_method(
            activity,
            "checkSelfPermission",
            "(Ljava/lang/String;)I",
            &[JValue::Object(&p)],
        )?
        .i()?;
    Ok(r == 0) // PackageManager.PERMISSION_GRANTED
}

/// True once the camera may be used, false if the scan was stopped first.
///
/// The thread stays attached for the whole wait, and every poll runs in its own JNI local
/// frame ([`in_frame`]), so the strings it creates are freed each time round and a Java
/// exception never stays pending into the next call.
fn camera_permission(app: &AndroidApp, stop: &mpsc::Receiver<()>) -> Result<bool, String> {
    let jerr = |e: jni::errors::Error| format!("Couldn't check camera access: {e}");
    with_jni(app, |env, activity| {
        if granted(env, activity)? {
            return Ok(Ok(true));
        }
        in_frame(env, |env| {
            let p = env.new_string(PERMISSION)?;
            let arr = env.new_object_array(1, "java/lang/String", &p)?;
            env.call_method(
                activity,
                "requestPermissions",
                "([Ljava/lang/String;I)V",
                &[JValue::Object(&arr), JValue::Int(7)],
            )?;
            Ok(())
        })?;

        // The system dialog steals window focus while up; once focus returns to our Activity
        // without PERMISSION_GRANTED (or after 30 s if the dialog never showed), treat as
        // denied immediately.
        let mut dialog_stole_focus = false;
        let deadline = Instant::now() + Duration::from_secs(30);
        let dialog_grace = Instant::now() + Duration::from_millis(1200);
        loop {
            match stop.recv_timeout(Duration::from_millis(200)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => return Ok(Ok(false)),
                Err(RecvTimeoutError::Timeout) => {}
            }
            if in_frame(env, |env| granted(env, activity))? {
                return Ok(Ok(true));
            }
            // If focus can't be read, assume we have it: the deadline below still ends the wait.
            let focused = in_frame(env, |env| {
                env.call_method(activity, "hasWindowFocus", "()Z", &[])?.z()
            })
            .unwrap_or(true);
            if !focused {
                dialog_stole_focus = true;
            } else if dialog_stole_focus || Instant::now() > dialog_grace {
                return Ok(Err(DENIED.to_owned()));
            }
            if Instant::now() > deadline {
                return Ok(Err(DENIED.to_owned()));
            }
        }
    })
    .map_err(jerr)?
}

// ---------------------------------------------------------------------------------------------
// Camera2 session
// ---------------------------------------------------------------------------------------------

struct Session {
    manager: *mut ffi::ACameraManager,
    device: *mut ffi::ACameraDevice,
    container: *mut ffi::ACaptureSessionOutputContainer,
    output: *mut ffi::ACaptureSessionOutput,
    target: *mut ffi::ACameraOutputTarget,
    request: *mut ffi::ACaptureRequest,
    session: *mut ffi::ACameraCaptureSession,
    // Kept alive while the camera writes into its window; dropped only after session + device close.
    _reader: Option<ImageReader>,
    // Read by the device callbacks through their context pointer; freed after device close or leaked on timeout.
    _context: Option<Box<CameraEvents>>,
    // Signalled by the session's `onClosed`, so the device is only closed after it.
    closed_tx: Option<Box<mpsc::SyncSender<()>>>,
    closed_rx: mpsc::Receiver<()>,
}

fn ok(status: ffi::camera_status_t, what: &str) -> Result<(), String> {
    if status == ffi::camera_status_t::ACAMERA_OK {
        Ok(())
    } else {
        Err(format!("Couldn't start the camera ({what}: {}).", status.0))
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_disconnected(ctx: *mut c_void, _device: *mut ffi::ACameraDevice) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is the `Box<CameraEvents>` held by the live `Session` (or leaked on timeout).
        let events = unsafe { &*ctx.cast::<CameraEvents>() };
        (events.error)("Another app is using the camera.".into());
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_error(ctx: *mut c_void, _device: *mut ffi::ACameraDevice, _code: c_int) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return;
        }
        // SAFETY: as above.
        let events = unsafe { &*ctx.cast::<CameraEvents>() };
        (events.error)("The camera stopped working. Try again.".into());
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_session_state(_ctx: *mut c_void, _s: *mut ffi::ACameraCaptureSession) {
    let _ = catch_unwind(AssertUnwindSafe(|| {}));
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_session_closed(ctx: *mut c_void, _s: *mut ffi::ACameraCaptureSession) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is the `Box<SyncSender>` held by the `Session` waiting for this call.
        let tx = unsafe { &*ctx.cast::<mpsc::SyncSender<()>>() };
        let _ = tx.try_send(());
    }));
}

#[allow(unsafe_code)]
impl Session {
    /// # Safety
    /// Must be dropped on the thread that called it.
    unsafe fn open(events: &CameraEvents) -> Result<Self, String> {
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);
        // Everything that can fail without a manager comes first, so an early return can't
        // leak one: from here on `Drop` releases whatever was created.
        let reader = ImageReader::new(WIDTH, HEIGHT, ImageFormat::YUV_420_888, 3)
            .map_err(|e| format!("Couldn't start the camera ({e})."))?;
        let mut s = Self {
            // SAFETY: `ACameraManager_create` takes no arguments and returns an owned manager
            // pointer (or null, checked immediately below); `Drop` frees it via `ACameraManager_delete`.
            manager: unsafe { ffi::ACameraManager_create() },
            device: ptr::null_mut(),
            container: ptr::null_mut(),
            output: ptr::null_mut(),
            target: ptr::null_mut(),
            request: ptr::null_mut(),
            session: ptr::null_mut(),
            _reader: Some(reader),
            _context: Some(Box::new(events.clone())),
            closed_tx: Some(Box::new(closed_tx)),
            closed_rx,
        };
        if s.manager.is_null() {
            return Err("Couldn't start the camera (no camera service).".into());
        }
        // SAFETY: `s.manager` is non-null and live until `Session::drop`.
        let (id, rotation) = unsafe { back_camera(s.manager) }?;

        // Frames: copy the Y plane of the newest image and hand it to the scanner.
        let sink = Arc::clone(&events.frame);
        let reader_mut = s._reader.as_mut().expect("reader initialized above");
        reader_mut
            .set_image_listener(Box::new(move |reader: &ImageReader| {
                let Ok(AcquireResult::Image(img)) = reader.acquire_latest_image() else {
                    return;
                };
                // Plane 0 of YUV_420_888 is brightness. Its size, row stride (rows are padded,
                // so usually wider than the image), pixel stride and length all come from the
                // camera driver; `pack_luma` checks every one against the plane the OS
                // returned before reading a byte. `plane_data` is that plane, with the
                // length `AImage_getPlaneData` reported, valid while `img` is alive.
                let (Ok(w), Ok(h), Ok(row_stride), Ok(pixel_stride), Ok(y)) = (
                    img.width(),
                    img.height(),
                    img.plane_row_stride(0),
                    img.plane_pixel_stride(0),
                    img.plane_data(0),
                ) else {
                    return;
                };
                if let Some((width, height, data)) = pack_luma(w, h, row_stride, pixel_stride, y) {
                    sink(GrayFrame {
                        width,
                        height,
                        data: Arc::new(data),
                        rotation,
                    });
                }
            }))
            .map_err(|e| format!("Couldn't start the camera ({e})."))?;
        let window = s
            ._reader
            .as_ref()
            .expect("reader initialized above")
            .window()
            .map_err(|e| format!("Couldn't start the camera ({e})."))?
            .ptr()
            .as_ptr();

        let ctx_ptr = (&**s._context.as_ref().expect("context initialized") as *const CameraEvents)
            .cast_mut()
            .cast();
        let mut device_cb = ffi::ACameraDevice_StateCallbacks {
            context: ctx_ptr,
            onDisconnected: Some(on_disconnected),
            onError: Some(on_error),
        };
        // SAFETY: `s.manager`, `id`, `window`, and the boxed callback contexts remain live for
        // the lifetime of `Session`; every NDK handle created here is freed in reverse order by `Drop`.
        unsafe {
            ok(
                ffi::ACameraManager_openCamera(
                    s.manager,
                    id.as_ptr(),
                    &mut device_cb,
                    &mut s.device,
                ),
                "open",
            )?;
            ok(
                ffi::ACaptureSessionOutputContainer_create(&mut s.container),
                "outputs",
            )?;
            ok(
                ffi::ACaptureSessionOutput_create(window, &mut s.output),
                "output",
            )?;
            ok(
                ffi::ACaptureSessionOutputContainer_add(s.container, s.output),
                "add output",
            )?;
            ok(
                ffi::ACameraOutputTarget_create(window, &mut s.target),
                "target",
            )?;
            ok(
                ffi::ACameraDevice_createCaptureRequest(
                    s.device,
                    ffi::ACameraDevice_request_template::TEMPLATE_PREVIEW,
                    &mut s.request,
                ),
                "request",
            )?;
            ok(
                ffi::ACaptureRequest_addTarget(s.request, s.target),
                "add target",
            )?;
            let session_cb = ffi::ACameraCaptureSession_stateCallbacks {
                context: (&**s.closed_tx.as_ref().expect("closed_tx initialized")
                    as *const mpsc::SyncSender<()>)
                    .cast_mut()
                    .cast(),
                onClosed: Some(on_session_closed),
                onReady: Some(on_session_state),
                onActive: Some(on_session_state),
            };
            ok(
                ffi::ACameraDevice_createCaptureSession(
                    s.device,
                    s.container,
                    &session_cb,
                    &mut s.session,
                ),
                "session",
            )?;
            let mut requests = [s.request];
            ok(
                ffi::ACameraCaptureSession_setRepeatingRequest(
                    s.session,
                    ptr::null_mut(),
                    1,
                    requests.as_mut_ptr(),
                    ptr::null_mut(),
                ),
                "repeat",
            )?;
        }
        Ok(s)
    }
}

/// The first back-facing camera's id and how far its sensor is rotated.
///
/// # Safety
/// `manager` must be a live `ACameraManager`.
#[allow(unsafe_code)]
unsafe fn back_camera(
    manager: *mut ffi::ACameraManager,
) -> Result<(std::ffi::CString, u16), String> {
    let mut list: *mut ffi::ACameraIdList = ptr::null_mut();
    ok(
        // SAFETY: Caller guarantees `manager` is a live `ACameraManager`; `list` is freed below.
        unsafe { ffi::ACameraManager_getCameraIdList(manager, &mut list) },
        "list",
    )?;
    if list.is_null() {
        return Err("This phone has no back camera.".into());
    }
    let mut found = None;
    // SAFETY: `list` is non-null and valid until `deleteCameraIdList`. `cameraIds` holds
    // `numCameras` pointers to NUL-terminated strings; both are checked before use. A metadata
    // entry's `data` points at `count` values of its `type_`, valid until the metadata is
    // freed, and is only read after the status, type, count and pointer were checked.
    unsafe {
        let count = usize::try_from((*list).numCameras).unwrap_or(0);
        let ids: &[*const std::ffi::c_char] = if (*list).cameraIds.is_null() {
            &[]
        } else {
            std::slice::from_raw_parts((*list).cameraIds, count)
        };
        for &id in ids {
            if id.is_null() {
                continue;
            }
            let mut meta: *mut ffi::ACameraMetadata = ptr::null_mut();
            if ffi::ACameraManager_getCameraCharacteristics(manager, id, &mut meta)
                != ffi::camera_status_t::ACAMERA_OK
                || meta.is_null()
            {
                continue;
            }
            let mut e: ffi::ACameraMetadata_const_entry = std::mem::zeroed();
            let back = ffi::ACameraMetadata_getConstEntry(
                meta,
                ffi::acamera_metadata_tag::ACAMERA_LENS_FACING.0,
                &mut e,
            ) == ffi::camera_status_t::ACAMERA_OK
                && u32::from(e.type_) == ffi::ACAMERA_TYPE_BYTE
                && e.count > 0
                && !e.data.u8_.is_null()
                && u32::from(*e.data.u8_)
                    == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK.0;
            let mut rotation = 90u16;
            let mut e: ffi::ACameraMetadata_const_entry = std::mem::zeroed();
            if ffi::ACameraMetadata_getConstEntry(
                meta,
                ffi::acamera_metadata_tag::ACAMERA_SENSOR_ORIENTATION.0,
                &mut e,
            ) == ffi::camera_status_t::ACAMERA_OK
                && u32::from(e.type_) == ffi::ACAMERA_TYPE_INT32
                && e.count > 0
                && !e.data.i32_.is_null()
            {
                // The sensor is mounted at 0, 90, 180 or 270 degrees; anything else is
                // rounded down to one of those so the preview is never skewed.
                rotation = ((*e.data.i32_).rem_euclid(360) / 90 * 90) as u16;
            }
            ffi::ACameraMetadata_free(meta);
            if back {
                found = Some((CStr::from_ptr(id).to_owned(), rotation));
                break;
            }
        }
        ffi::ACameraManager_deleteCameraIdList(list);
    }
    found.ok_or_else(|| String::from("This phone has no back camera."))
}

#[allow(unsafe_code)]
impl Drop for Session {
    fn drop(&mut self) {
        let mut graceful = true;
        // SAFETY: close the NDK capture session and camera device *before* dropping `ImageReader`
        // or the callback `Box`es. If `ACameraCaptureSession_close` ever times out waiting for
        // `onClosed`, `retire_callback_boxes` leaks `_context` and `closed_tx` via `mem::forget`
        // so a wedged Binder/HAL thread can never dereference freed memory.
        unsafe {
            if !self.session.is_null() {
                ffi::ACameraCaptureSession_stopRepeating(self.session);
                ffi::ACameraCaptureSession_abortCaptures(self.session);
                ffi::ACameraCaptureSession_close(self.session);
                self.session = ptr::null_mut();
                graceful = self.closed_rx.recv_timeout(Duration::from_secs(2)).is_ok();
            }
            if !self.request.is_null() {
                ffi::ACaptureRequest_free(self.request);
                self.request = ptr::null_mut();
            }
            if !self.target.is_null() {
                ffi::ACameraOutputTarget_free(self.target);
                self.target = ptr::null_mut();
            }
            if !self.output.is_null() {
                ffi::ACaptureSessionOutput_free(self.output);
                self.output = ptr::null_mut();
            }
            if !self.container.is_null() {
                ffi::ACaptureSessionOutputContainer_free(self.container);
                self.container = ptr::null_mut();
            }
            if !self.device.is_null() {
                ffi::ACameraDevice_close(self.device);
                self.device = ptr::null_mut();
            }
            if !self.manager.is_null() {
                ffi::ACameraManager_delete(self.manager);
                self.manager = ptr::null_mut();
            }
        }
        if graceful {
            drop(self._reader.take());
        } else {
            // If `ACameraCaptureSession_close` timed out on a wedged HAL/Binder thread, leak
            // the `AImageReader` alongside the callback boxes so late frame callbacks cannot UAF.
            std::mem::forget(self._reader.take());
        }
        crate::security_helpers::retire_callback_boxes(
            graceful,
            self._context.take(),
            self.closed_tx.take(),
        );
    }
}
