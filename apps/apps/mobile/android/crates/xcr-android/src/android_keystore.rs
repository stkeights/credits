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

//! Android secure storage: an AES-256-GCM key in the Android Keystore wraps each secret, and
//! the wrapped bytes live in app-private files.
//!
//! The key is generated inside the Keystore and can't be exported, so a copy of the files is
//! useless off this phone. Reinstalling the app deletes both.
//!
//! **The key needs the phone's owner.** On a phone with a screen lock the wrapping key
//! (`credits-secure-store-v2`) is made with:
//!
//! - `setIsStrongBoxBacked(true)` where the phone has StrongBox (API 28+), falling back to the
//!   TEE when it has none;
//! - `setUserAuthenticationRequired(true)`, usable for [`AUTH_VALIDITY_SECS`] after the owner
//!   proves it is them with a strong biometric or the screen-lock PIN, pattern or password:
//!   `setUserAuthenticationParameters(…, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)` on
//!   API 30+, `setUserAuthenticationValidityDurationSeconds` on API 26–29. A phone without
//!   biometrics therefore still works with its PIN;
//! - `setUnlockedDeviceRequired(true)` (API 28+), so it can't be used while the phone is locked;
//! - `setInvalidatedByBiometricEnrollment(false)`: adding a fingerprint doesn't destroy it.
//!
//! So malware, a rooted shell or `adb` on a phone that is merely unlocked cannot quietly decrypt
//! the device secret: the key works only in the seconds after the owner has authenticated. When
//! the window has passed, the Keystore refuses (`UserNotAuthenticatedException`) and the app
//! shows the system's confirm-credential screen (`KeyguardManager`), then tries again once.
//!
//! **Existing wallets.** Secrets written before this key existed are wrapped by the older key
//! (`credits-secure-store`, no user authentication). The next time such a secret is read, it is
//! wrapped again under the new key, the old file is removed, and the old key is deleted once no
//! secret uses it. Nothing changes for the wallet file itself, so no wallet stops opening. A
//! phone with no screen lock can't make an authentication-bound key; it keeps using the older
//! kind until a screen lock is set, and is moved over on the next read after that.
//!
//! **Turning the screen lock off** makes Android destroy authentication-bound keys. The device
//! secret is then gone and the wallet is restored from its recovery phrase, as with a new phone.
//!
//! **Biometric-only unlock (a `BiometricPrompt` with a `CryptoObject` on every use) isn't
//! offered on Android yet.** Its result arrives through `BiometricPrompt.AuthenticationCallback`,
//! an abstract Java class that JNI can't subclass, and this NativeActivity app ships no Java
//! code. It needs a small Kotlin/Java shim (a `GameActivity`, or a dex built with Gradle) that
//! calls back into Rust; `biometric()` returns `None` until then. The system confirm-credential
//! screen above offers the phone's biometric itself where Android supports it (Android 10+).
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing Android Keystore key aliases (`credits-secure-store-v2` / `credits-secure-store`),
//! AES-256-GCM wrapped-file layout, or migration logic locks existing local Android installs
//! (24-word recovery phrase restore still works).
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEALED_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use jni::JNIEnv;
use jni::objects::{JByteArray, JObject, JValue};
use winit::platform::android::activity::AndroidApp;
use xcr_mobile::core::{Biometric, Protection, SecureError, SecureStore};

/// The original wrapping key: no user authentication. Kept only to read, and move, secrets that
/// existing installs wrote with it, and for phones without a screen lock.
const LEGACY_ALIAS: &str = "credits-secure-store";
/// The wrapping key that needs the owner's biometric or screen-lock credential.
const AUTH_ALIAS: &str = "credits-secure-store-v2";
/// How long the key stays usable after the owner authenticates: long enough to finish opening
/// the wallet, short enough that nothing else on the phone can use it later.
const AUTH_VALIDITY_SECS: i32 = 30;
/// How long the confirm-credential screen may stay open before the read gives up.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

const GCM_IV_LEN: usize = 12;
const GCM_TAG_BITS: i32 = 128;
const GCM_TAG_BYTES: usize = 16;
// `Cipher.ENCRYPT_MODE`, `Cipher.DECRYPT_MODE`, `KeyProperties.PURPOSE_ENCRYPT | PURPOSE_DECRYPT`.
const ENCRYPT_MODE: i32 = 1;
const DECRYPT_MODE: i32 = 2;
const PURPOSE_ENCRYPT_DECRYPT: i32 = 3;
// `KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL` (API 30).
const AUTH_BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL: i32 = 1 | 2;

/// Which key wraps a secret file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wrap {
    Legacy,
    UserAuth,
}

impl Wrap {
    fn alias(self) -> &'static str {
        match self {
            Self::Legacy => LEGACY_ALIAS,
            Self::UserAuth => AUTH_ALIAS,
        }
    }
}

/// Why a Keystore operation failed.
#[derive(Debug)]
enum KsError {
    /// The owner hasn't authenticated within [`AUTH_VALIDITY_SECS`].
    NeedsAuth,
    /// Android destroyed the key (the screen lock was removed), or it doesn't exist.
    KeyGone,
    Other(String),
}

impl From<jni::errors::Error> for KsError {
    fn from(e: jni::errors::Error) -> Self {
        Self::Other(e.to_string())
    }
}

type KsResult<T> = Result<T, KsError>;

/// A secret file's IV and `ciphertext+tag`.
type Sealed = ([u8; GCM_IV_LEN], Vec<u8>);

pub struct Keystore {
    app: AndroidApp,
    dir: PathBuf,
}

impl Keystore {
    pub fn new(app: AndroidApp, data_dir: PathBuf) -> Self {
        Self {
            app,
            dir: data_dir.join("secure"),
        }
    }

    fn safe_name(name: &str) -> String {
        crate::security_helpers::safe_keystore_name(name)
    }

    /// `<name>.bin` for the legacy key, `<name>.v2.bin` for the authentication-bound key.
    fn file(&self, name: &str, wrap: Wrap) -> PathBuf {
        let safe = Self::safe_name(name);
        match wrap {
            Wrap::Legacy => self.dir.join(format!("{safe}.bin")),
            Wrap::UserAuth => self.dir.join(format!("{safe}.v2.bin")),
        }
    }

    /// Runs `f` with a JNI env attached to this thread and the Activity. A Java exception is
    /// classified while it is still pending, then cleared: see [`crate::android::with_jni`].
    fn with_env<R>(
        &self,
        f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> KsResult<R>,
    ) -> KsResult<R> {
        let mut out = None;
        let jni = crate::android::with_jni(&self.app, |env, activity| {
            let r = f(env, activity);
            let r = match r {
                Err(KsError::Other(msg)) => {
                    Err(classify_pending(env).unwrap_or(KsError::Other(msg)))
                }
                other => other,
            };
            out = Some(r);
            Ok(())
        });
        match (jni, out) {
            (_, Some(r)) => r,
            (Err(e), None) => Err(KsError::Other(format!("Android Keystore: {e}"))),
            (Ok(()), None) => Err(KsError::Other("Android Keystore: no result".into())),
        }
    }

    /// `KeyguardManager.isDeviceSecure()`: the phone has a PIN, pattern or password.
    /// Propagates JNI errors so callers fail closed instead of silently downgrading key security.
    fn device_secure(&self) -> KsResult<bool> {
        self.with_env(|env, activity| {
            let Some(km) = keyguard(env, activity)? else {
                return Ok(false);
            };
            Ok(env.call_method(&km, "isDeviceSecure", "()Z", &[])?.z()?)
        })
    }

    /// Runs a Keystore operation that may need the owner. If the Keystore says they haven't
    /// authenticated recently, shows the system confirm-credential screen and tries again while
    /// it is open: the operation succeeds as soon as the owner has confirmed, and the read is
    /// cancelled once the app is back in front without that (or after [`CONFIRM_TIMEOUT`]).
    fn with_user_auth<R>(
        &self,
        reason: &str,
        mut op: impl FnMut(&mut JNIEnv<'_>) -> KsResult<R>,
    ) -> Result<R, SecureError> {
        match self.with_env(|env, _| op(env)) {
            Err(KsError::NeedsAuth) => {}
            other => return other.map_err(secure_error),
        }
        self.start_confirm_device_credential(reason)?;
        let focused = || {
            self.with_env(|env, activity| {
                Ok(env
                    .call_method(activity, "hasWindowFocus", "()Z", &[])?
                    .z()?)
            })
            .unwrap_or(false)
        };
        let t0 = Instant::now();
        let mut left_app = false;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            match self.with_env(|env, _| op(env)) {
                Err(KsError::NeedsAuth) => {}
                other => return other.map_err(secure_error),
            }
            // The confirm screen takes the focus; getting it back without a confirmation
            // means it was dismissed.
            let now_focused = focused();
            if !now_focused {
                left_app = true;
            } else if left_app || t0.elapsed() > Duration::from_secs(10) {
                return Err(SecureError::Cancelled);
            }
            if t0.elapsed() > CONFIRM_TIMEOUT {
                return Err(SecureError::Cancelled);
            }
        }
    }

    /// Starts `KeyguardManager.createConfirmDeviceCredentialIntent`: Android's own screen for
    /// the screen-lock credential (and, on Android 10+, the phone's biometric).
    fn start_confirm_device_credential(&self, reason: &str) -> Result<(), SecureError> {
        let description = if reason.is_empty() {
            "Confirm it's you to open your Credits wallet."
        } else {
            reason
        };
        let started = self
            .with_env(|env, activity| {
                let Some(km) = keyguard(env, activity)? else {
                    return Ok(false);
                };
                let title = env.new_string("Unlock Credits")?;
                let text = env.new_string(description)?;
                let intent = env
                    .call_method(
                        &km,
                        "createConfirmDeviceCredentialIntent",
                        "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/Intent;",
                        &[JValue::Object(&title), JValue::Object(&text)],
                    )?
                    .l()?;
                // `null` when the phone has no screen lock.
                if intent.is_null() {
                    return Ok(false);
                }
                env.call_method(
                    activity,
                    "startActivity",
                    "(Landroid/content/Intent;)V",
                    &[JValue::Object(&intent)],
                )?;
                Ok(true)
            })
            .map_err(secure_error)?;
        if started {
            Ok(())
        } else {
            Err(SecureError::Unavailable(
                "This phone has no screen lock to confirm.".into(),
            ))
        }
    }

    fn write_sealed(
        &self,
        path: &Path,
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<(), SecureError> {
        // `read_sealed` reads the first `GCM_IV_LEN` bytes back as the IV. If the provider ever
        // chose another length the file would be unreadable, so refuse to write it at all.
        if iv.len() != GCM_IV_LEN || ciphertext.len() < GCM_TAG_BYTES {
            return Err(SecureError::Failed(
                "Android Keystore returned an unexpected IV or tag length.".into(),
            ));
        }
        let sealed = [iv, ciphertext].concat();
        fs::create_dir_all(&self.dir).map_err(|e| SecureError::Failed(e.to_string()))?;
        let seq = SEALED_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let tmp = self
            .dir
            .join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        let res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(&sealed)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res.map_err(|e| SecureError::Failed(e.to_string()))
    }

    /// Wraps `secret` under the authentication-bound key and writes it, replacing any copy
    /// under the legacy key. `Ok(false)` when that key can't be made on this phone.
    fn put_user_auth(&self, name: &str, secret: &[u8], reason: &str) -> Result<bool, SecureError> {
        let made = self
            .with_env(|env, _| ensure_auth_key(env))
            .map_err(secure_error)?;
        if !made {
            return Ok(false);
        }
        let sealed = self.with_user_auth(reason, |env| {
            match seal(env, Wrap::UserAuth, name, secret) {
                Err(KsError::KeyGone) => {
                    let _ = delete_key(env, AUTH_ALIAS);
                    if !ensure_auth_key(env)? {
                        return Err(KsError::KeyGone);
                    }
                    seal(env, Wrap::UserAuth, name, secret)
                }
                other => other,
            }
        });
        let (iv, ciphertext) = sealed?;
        self.write_sealed(&self.file(name, Wrap::UserAuth), iv, ciphertext)?;
        let _ = fs::remove_file(self.file(name, Wrap::Legacy));
        Ok(true)
    }

    /// Deletes the legacy key once no file is wrapped by it any more.
    fn retire_legacy_key_if_unused(&self) {
        let still_used = fs::read_dir(&self.dir).is_ok_and(|entries| {
            entries.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.ends_with(".bin") && !n.ends_with(".v2.bin")
            })
        });
        if !still_used {
            let _ = self.with_env(|env, _| delete_key(env, LEGACY_ALIAS));
        }
    }
}

/// Reads `iv || ciphertext+tag` from a file. Taking the IV as an array means the split happened
/// where the length was checked, so nothing can slice past the end of a short or damaged file.
fn read_sealed(path: &Path) -> Result<Option<Sealed>, SecureError> {
    let Ok(sealed) = fs::read(path) else {
        return Ok(None);
    };
    let Some((iv, ciphertext)) = sealed
        .split_first_chunk::<GCM_IV_LEN>()
        .filter(|(_, ciphertext)| ciphertext.len() >= GCM_TAG_BYTES)
    else {
        return Err(SecureError::Failed("Stored secret is damaged.".into()));
    };
    Ok(Some((*iv, ciphertext.to_vec())))
}

fn secure_error(e: KsError) -> SecureError {
    match e {
        KsError::NeedsAuth => SecureError::Cancelled,
        KsError::KeyGone => SecureError::Failed(
            "Android deleted this phone's wallet key, which happens when the screen lock is \
             turned off. Restore the wallet from its recovery phrase."
                .into(),
        ),
        KsError::Other(m) => SecureError::Failed(format!("Android Keystore: {m}")),
    }
}

/// Classifies and clears the pending Java exception, if any.
fn classify_pending(env: &mut JNIEnv<'_>) -> Option<KsError> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let ex = env.exception_occurred().ok()?;
    let _ = env.exception_clear();
    let is = |env: &mut JNIEnv<'_>, class: &str| match env.is_instance_of(&ex, class) {
        Ok(b) => b,
        Err(_) => {
            // A class missing on this API level throws `NoClassDefFoundError`; clear it.
            let _ = env.exception_clear();
            false
        }
    };
    if is(
        env,
        "android/security/keystore/UserNotAuthenticatedException",
    ) {
        return Some(KsError::NeedsAuth);
    }
    if is(
        env,
        "android/security/keystore/KeyPermanentlyInvalidatedException",
    ) {
        return Some(KsError::KeyGone);
    }
    let text = env
        .call_method(&ex, "toString", "()Ljava/lang/String;", &[])
        .and_then(|v| v.l())
        .ok()
        .filter(|s| !s.is_null())
        .and_then(|s| env.get_string(&s.into()).ok().map(String::from));
    let _ = env.exception_clear();
    Some(KsError::Other(
        text.unwrap_or_else(|| "Java exception".into()),
    ))
}

fn sdk_int(env: &mut JNIEnv<'_>) -> jni::errors::Result<i32> {
    env.get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
        .i()
}

/// `Context.getSystemService("keyguard")`.
fn keyguard<'a>(
    env: &mut JNIEnv<'a>,
    activity: &JObject<'_>,
) -> jni::errors::Result<Option<JObject<'a>>> {
    let name = env.new_string("keyguard")?;
    let km = env
        .call_method(
            activity,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&name)],
        )?
        .l()?;
    Ok((!km.is_null()).then_some(km))
}

fn android_keystore<'a>(env: &mut JNIEnv<'a>) -> jni::errors::Result<JObject<'a>> {
    let provider = env.new_string("AndroidKeyStore")?;
    let ks = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &ks,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&JObject::null())],
    )?;
    Ok(ks)
}

fn has_key(env: &mut JNIEnv<'_>, alias: &str) -> jni::errors::Result<bool> {
    let ks = android_keystore(env)?;
    let alias = env.new_string(alias)?;
    env.call_method(
        &ks,
        "containsAlias",
        "(Ljava/lang/String;)Z",
        &[JValue::Object(&alias)],
    )?
    .z()
}

fn delete_key(env: &mut JNIEnv<'_>, alias: &str) -> KsResult<()> {
    let ks = android_keystore(env)?;
    let alias = env.new_string(alias)?;
    env.call_method(
        &ks,
        "deleteEntry",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&alias)],
    )?;
    Ok(())
}

/// Generates a key in the Keystore. With `user_auth`, the key needs the owner (see the module
/// docs); with `strongbox`, it must live in StrongBox.
fn generate_key(
    env: &mut JNIEnv<'_>,
    alias: &str,
    user_auth: bool,
    strongbox: bool,
) -> jni::errors::Result<()> {
    let sdk = sdk_int(env)?;
    let alias = env.new_string(alias)?;
    let builder_cls = "android/security/keystore/KeyGenParameterSpec$Builder";
    let builder_sig = "Landroid/security/keystore/KeyGenParameterSpec$Builder;";
    let builder = env.new_object(
        builder_cls,
        "(Ljava/lang/String;I)V",
        &[JValue::Object(&alias), JValue::Int(PURPOSE_ENCRYPT_DECRYPT)],
    )?;
    let gcm = env.new_string("GCM")?;
    let modes = env.new_object_array(1, "java/lang/String", &gcm)?;
    env.call_method(
        &builder,
        "setBlockModes",
        format!("([Ljava/lang/String;){builder_sig}"),
        &[JValue::Object(&modes)],
    )?;
    let none = env.new_string("NoPadding")?;
    let paddings = env.new_object_array(1, "java/lang/String", &none)?;
    env.call_method(
        &builder,
        "setEncryptionPaddings",
        format!("([Ljava/lang/String;){builder_sig}"),
        &[JValue::Object(&paddings)],
    )?;
    env.call_method(
        &builder,
        "setKeySize",
        format!("(I){builder_sig}"),
        &[JValue::Int(256)],
    )?;
    if user_auth {
        env.call_method(
            &builder,
            "setUserAuthenticationRequired",
            format!("(Z){builder_sig}"),
            &[JValue::Bool(1)],
        )?;
        if sdk >= 30 {
            env.call_method(
                &builder,
                "setUserAuthenticationParameters",
                format!("(II){builder_sig}"),
                &[
                    JValue::Int(AUTH_VALIDITY_SECS),
                    JValue::Int(AUTH_BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL),
                ],
            )?;
        } else {
            // API 26–29: any strong biometric or the screen-lock credential counts.
            env.call_method(
                &builder,
                "setUserAuthenticationValidityDurationSeconds",
                format!("(I){builder_sig}"),
                &[JValue::Int(AUTH_VALIDITY_SECS)],
            )?;
        }
        env.call_method(
            &builder,
            "setInvalidatedByBiometricEnrollment",
            format!("(Z){builder_sig}"),
            &[JValue::Bool(0)],
        )?;
        if sdk >= 28 {
            env.call_method(
                &builder,
                "setUnlockedDeviceRequired",
                format!("(Z){builder_sig}"),
                &[JValue::Bool(1)],
            )?;
        }
    }
    if strongbox && sdk >= 28 {
        env.call_method(
            &builder,
            "setIsStrongBoxBacked",
            format!("(Z){builder_sig}"),
            &[JValue::Bool(1)],
        )?;
    }
    let spec = env
        .call_method(
            &builder,
            "build",
            "()Landroid/security/keystore/KeyGenParameterSpec;",
            &[],
        )?
        .l()?;
    let aes = env.new_string("AES")?;
    let provider = env.new_string("AndroidKeyStore")?;
    let kg = env
        .call_static_method(
            "javax/crypto/KeyGenerator",
            "getInstance",
            "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
            &[JValue::Object(&aes), JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &kg,
        "init",
        "(Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Object(&spec)],
    )?;
    env.call_method(&kg, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?;
    Ok(())
}

/// Makes the authentication-bound key if it doesn't exist: in StrongBox where the phone has
/// one, otherwise in the TEE. `Ok(false)` when the phone can't make one (no screen lock).
fn ensure_auth_key(env: &mut JNIEnv<'_>) -> KsResult<bool> {
    if has_key(env, AUTH_ALIAS)? {
        return Ok(true);
    }
    for strongbox in [true, false] {
        match generate_key(env, AUTH_ALIAS, true, strongbox) {
            Ok(()) => return Ok(true),
            Err(e) => {
                // `StrongBoxUnavailableException`, or `IllegalStateException` without a screen
                // lock: clear it and try the next option.
                let why = classify_pending(env).map_or_else(|| e.to_string(), |k| format!("{k:?}"));
                log::warn!("Keystore: no authentication-bound key (strongbox={strongbox}): {why}");
            }
        }
    }
    Ok(false)
}

/// The legacy key, made the first time on a phone without a screen lock.
fn legacy_key<'a>(env: &mut JNIEnv<'a>, create: bool) -> KsResult<JObject<'a>> {
    if create && !has_key(env, LEGACY_ALIAS)? {
        generate_key(env, LEGACY_ALIAS, false, false)?;
    }
    load_key(env, LEGACY_ALIAS)
}

fn load_key<'a>(env: &mut JNIEnv<'a>, alias: &str) -> KsResult<JObject<'a>> {
    let ks = android_keystore(env)?;
    let alias = env.new_string(alias)?;
    let key = env
        .call_method(
            &ks,
            "getKey",
            "(Ljava/lang/String;[C)Ljava/security/Key;",
            &[JValue::Object(&alias), JValue::Object(&JObject::null())],
        )?
        .l()?;
    // `getKey` returns null rather than throwing when the alias holds no key.
    if key.is_null() {
        return Err(KsError::KeyGone);
    }
    Ok(key)
}

fn cipher<'a>(env: &mut JNIEnv<'a>) -> jni::errors::Result<JObject<'a>> {
    let transformation = env.new_string("AES/GCM/NoPadding")?;
    env.call_static_method(
        "javax/crypto/Cipher",
        "getInstance",
        "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
        &[JValue::Object(&transformation)],
    )?
    .l()
}

/// Overwrites a JNI `byte[]` with zeros on drop (including early `?` returns and panics).
struct JByteArrayWiper<'local> {
    env: JNIEnv<'local>,
    arr: JByteArray<'local>,
    len: usize,
}

impl<'local> JByteArrayWiper<'local> {
    fn new(env: &JNIEnv<'local>, arr: JByteArray<'local>, len: usize) -> Self {
        // SAFETY: `Drop` only calls `set_byte_array_region` on `self.arr` within the same
        // JNI local reference frame and creates no new local references.
        #[allow(unsafe_code)]
        let cloned = unsafe { env.unsafe_clone() };
        Self {
            env: cloned,
            arr,
            len,
        }
    }

    fn as_obj(&self) -> &JByteArray<'local> {
        &self.arr
    }
}

impl Drop for JByteArrayWiper<'_> {
    fn drop(&mut self) {
        if self.len > 0 {
            let zeros = vec![0i8; self.len];
            let _ = self.env.set_byte_array_region(&self.arr, 0, &zeros);
        }
    }
}

/// The IV the Keystore chose for this encryption, and `ciphertext+tag` bound to `name` via AAD.
fn seal(
    env: &mut JNIEnv<'_>,
    wrap: Wrap,
    name: &str,
    plain: &[u8],
) -> KsResult<(Vec<u8>, Vec<u8>)> {
    let key = match wrap {
        Wrap::Legacy => legacy_key(env, true)?,
        Wrap::UserAuth => load_key(env, wrap.alias())?,
    };
    let c = cipher(env)?;
    env.call_method(
        &c,
        "init",
        "(ILjava/security/Key;)V",
        &[JValue::Int(ENCRYPT_MODE), JValue::Object(&key)],
    )?;
    let iv = JByteArray::from(env.call_method(&c, "getIV", "()[B", &[])?.l()?);
    let aad_bytes = crate::security_helpers::keystore_aad(name);
    let aad = env.byte_array_from_slice(&aad_bytes)?;
    env.call_method(&c, "updateAAD", "([B)V", &[JValue::Object(&aad)])?;
    let input_raw = env.byte_array_from_slice(plain)?;
    let input = JByteArrayWiper::new(env, input_raw, plain.len());
    let ct = JByteArray::from(
        env.call_method(&c, "doFinal", "([B)[B", &[JValue::Object(input.as_obj())])?
            .l()?,
    );
    drop(input);
    Ok((env.convert_byte_array(&iv)?, env.convert_byte_array(&ct)?))
}

/// Opens `iv || ciphertext+tag` bound to `name` via AAD. Never makes a key: a missing key is [`KsError::KeyGone`].
fn open(
    env: &mut JNIEnv<'_>,
    wrap: Wrap,
    name: &str,
    iv: &[u8; GCM_IV_LEN],
    ciphertext: &[u8],
) -> KsResult<Vec<u8>> {
    let key = load_key(env, wrap.alias())?;
    let c = cipher(env)?;
    let iv = env.byte_array_from_slice(iv)?;
    let spec = env.new_object(
        "javax/crypto/spec/GCMParameterSpec",
        "(I[B)V",
        &[JValue::Int(GCM_TAG_BITS), JValue::Object(&iv)],
    )?;
    env.call_method(
        &c,
        "init",
        "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[
            JValue::Int(DECRYPT_MODE),
            JValue::Object(&key),
            JValue::Object(&spec),
        ],
    )?;
    let aad_bytes = crate::security_helpers::keystore_aad(name);
    let aad = env.byte_array_from_slice(&aad_bytes)?;
    env.call_method(&c, "updateAAD", "([B)V", &[JValue::Object(&aad)])?;
    let input = env.byte_array_from_slice(ciphertext)?;
    let plain_raw = JByteArray::from(
        env.call_method(&c, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?,
    );
    let plain_len = env.get_array_length(&plain_raw).unwrap_or(0).max(0) as usize;
    let plain = JByteArrayWiper::new(env, plain_raw, plain_len);
    let out = env.convert_byte_array(plain.as_obj())?;
    drop(plain);
    Ok(out)
}

impl Keystore {
    /// Checks `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)` (API 30+) or
    /// `BiometricManager.canAuthenticate()` (API 29) and `KeyguardManager.isDeviceSecure()`
    /// so Android phones with enrolled strong biometrics offer biometric/device unlock through
    /// the authentication-bound Keystore key (`credits-secure-store-v2`).
    fn query_biometric(&self) -> Option<Biometric> {
        // BiometricManager.BIOMETRIC_SUCCESS = 0; Authenticators.BIOMETRIC_STRONG = 15.
        const BIOMETRIC_SUCCESS: i32 = 0;
        const BIOMETRIC_STRONG: i32 = 15;
        let ok = self.with_env(|env, activity| {
            let sdk = env
                .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
                .i()?;
            if sdk < 29 {
                return Ok(false);
            }
            let svc_name = env.new_string("biometric")?;
            let mgr = env
                .call_method(
                    activity,
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(&svc_name)],
                )?
                .l()?;
            if mgr.is_null() {
                return Ok(false);
            }
            let status = if sdk >= 30 {
                env.call_method(
                    &mgr,
                    "canAuthenticate",
                    "(I)I",
                    &[JValue::Int(BIOMETRIC_STRONG)],
                )?
                .i()?
            } else {
                env.call_method(&mgr, "canAuthenticate", "()I", &[])?.i()?
            };
            Ok(status == BIOMETRIC_SUCCESS)
        });
        match ok {
            Ok(true) => Some(Biometric::Device),
            _ => None,
        }
    }
}

impl SecureStore for Keystore {
    fn biometric(&self) -> Option<Biometric> {
        self.query_biometric()
    }

    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError> {
        if protection == Protection::Biometric {
            if self.query_biometric().is_none() || !self.device_secure().map_err(secure_error)? {
                return Err(SecureError::Unavailable(
                    "Set up a fingerprint or face unlock in Android Settings first.".into(),
                ));
            }
            return match self.put_user_auth(name, secret, "Unlock Credits") {
                Ok(true) => Ok(()),
                Ok(false) => Err(SecureError::Failed(
                    "Android Keystore could not create a biometric-bound key.".into(),
                )),
                Err(e) => Err(e),
            };
        }
        // Fail closed on JNI errors checking `isDeviceSecure()`: never silently downgrade
        // to `Wrap::Legacy` when Keyguard status could not be queried.
        if self.device_secure().map_err(secure_error)? {
            // Fail closed on any hardware user-auth Keystore error: never silently downgrade
            // to `Wrap::Legacy` or delete an existing `.v2.bin` secret.
            return match self.put_user_auth(name, secret, "") {
                Ok(true) => Ok(()),
                Ok(false) => Err(SecureError::Failed(
                    "Android Keystore could not create an authentication-bound key.".into(),
                )),
                Err(e) => Err(e),
            };
        }
        if self.file(name, Wrap::UserAuth).exists() {
            return Err(SecureError::Unavailable(
                "Turn your phone's screen lock back on before updating wallet secrets.".into(),
            ));
        }
        let (iv, ciphertext) = self
            .with_env(|env, _| seal(env, Wrap::Legacy, name, secret))
            .map_err(secure_error)?;
        self.write_sealed(&self.file(name, Wrap::Legacy), iv, ciphertext)?;
        Ok(())
    }

    fn get(&self, name: &str, reason: &str) -> Result<Option<Vec<u8>>, SecureError> {
        if let Some((iv, ciphertext)) = read_sealed(&self.file(name, Wrap::UserAuth))? {
            return self
                .with_user_auth(reason, |env| {
                    open(env, Wrap::UserAuth, name, &iv, &ciphertext)
                })
                .map(Some);
        }
        let Some((iv, ciphertext)) = read_sealed(&self.file(name, Wrap::Legacy))? else {
            return Ok(None);
        };
        let plain = self
            .with_env(|env, _| open(env, Wrap::Legacy, name, &iv, &ciphertext))
            .map_err(secure_error)?;
        // Written before the authentication-bound key existed, or without a screen lock: wrap
        // it again under that key now that the owner is here, if the phone can make one.
        if matches!(self.device_secure(), Ok(true)) {
            match self.put_user_auth(name, &plain, reason) {
                Ok(true) => self.retire_legacy_key_if_unused(),
                Ok(false) => {}
                Err(e) => log::warn!("Keystore: {name} not moved to the new key yet: {e}"),
            }
        }
        Ok(Some(plain))
    }

    fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.file(name, Wrap::UserAuth));
        let _ = fs::remove_file(self.file(name, Wrap::Legacy));
    }
}
