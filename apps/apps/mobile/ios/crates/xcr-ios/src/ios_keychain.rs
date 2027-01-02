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

//! iOS secure storage: Keychain items that never leave this device, with Face ID / Touch ID
//! access control for the biometric unlock copy of the seed.
//!
//! - Device-only items use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: readable only by
//!   this app, only while the phone is unlocked, and excluded from backups and iCloud.
//! - Biometric items add `kSecAccessControlBiometryCurrentSet` on
//!   `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. Reading one makes iOS show Face ID or
//!   Touch ID itself (with the app's `NSFaceIDUsageDescription`); the app never sees the
//!   biometric. iOS deletes the item if the enrolled face or fingers change, or if the phone's
//!   passcode is removed.
//!
//! Keychain reads block until the user answers the prompt, so the wallet calls this only from
//! its worker thread.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing the iOS Keychain `SERVICE` (`org.credits.mobile`), account names, or item-class
//! attributes locks existing local iOS installs (24-word recovery phrase restore still works).
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::ffi::{c_ulong, c_void};
use std::ptr;

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSData, NSDictionary, NSString};
use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
use security_framework::item::{ItemClass, ItemSearchOptions, SearchResult};
use security_framework::passwords::{PasswordOptions, delete_generic_password_options};
use xcr_mobile::core::{Biometric, Protection, SecureError, SecureStore};

const SERVICE: &str = "org.credits.mobile";

// Keychain status codes (`SecBase.h`).
const ERR_SUCCESS: i32 = 0;
const ERR_DUPLICATE_ITEM: i32 = -25299;
const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_USER_CANCELED: i32 = -128;
const ERR_AUTH_FAILED: i32 = -25293;
const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;

/// `kSecAccessControlBiometryCurrentSet` (`SecAccessControl.h`).
const BIOMETRY_CURRENT_SET: c_ulong = 1 << 3;

#[allow(unsafe_code)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: &'static NSString;
    static kSecClassGenericPassword: &'static NSString;
    static kSecAttrService: &'static NSString;
    static kSecAttrAccount: &'static NSString;
    static kSecValueData: &'static NSString;
    static kSecAttrAccessControl: &'static NSString;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: &'static NSString;
    static kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly: &'static NSString;

    fn SecAccessControlCreateWithFlags(
        allocator: *const c_void,
        protection: *const c_void,
        flags: c_ulong,
        error: *mut *mut c_void,
    ) -> *mut c_void;
    fn SecItemAdd(attributes: *const c_void, result: *mut *const c_void) -> i32;
    fn SecItemUpdate(query: *const c_void, attributes_to_update: *const c_void) -> i32;
}

pub struct Keychain;

fn options(name: &str) -> PasswordOptions {
    PasswordOptions::new_generic_password(SERVICE, name)
}

fn error_code(code: i32) -> SecureError {
    match code {
        ERR_USER_CANCELED => SecureError::Cancelled,
        ERR_AUTH_FAILED => SecureError::Failed("Face ID or Touch ID didn't match.".into()),
        ERR_INTERACTION_NOT_ALLOWED => SecureError::Unavailable("Unlock your phone first.".into()),
        other => SecureError::Failed(security_framework::base::Error::from_code(other).to_string()),
    }
}

fn error(e: &security_framework::base::Error) -> SecureError {
    error_code(e.code())
}

fn ns_str_obj(s: &str) -> Retained<AnyObject> {
    Retained::into_super(Retained::into_super(NSString::from_str(s)))
}

fn ns_data_obj(bytes: &[u8]) -> Retained<AnyObject> {
    Retained::into_super(Retained::into_super(NSData::with_bytes(bytes)))
}

#[allow(unsafe_code)]
fn create_access_control(protection: Protection) -> Result<Retained<AnyObject>, SecureError> {
    // SAFETY: `SecAccessControlCreateWithFlags` returns a +1 retained CoreFoundation object
    // (toll-free bridged to `AnyObject`) on success, or writes a +1 retained `CFErrorRef` on
    // failure; both are wrapped into `Retained` so they are released exactly once.
    unsafe {
        let (prot_key, flags) = match protection {
            Protection::DeviceOnly => (kSecAttrAccessibleWhenUnlockedThisDeviceOnly, 0),
            Protection::Biometric => (
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                BIOMETRY_CURRENT_SET,
            ),
        };
        let mut err: *mut c_void = ptr::null_mut();
        let raw = SecAccessControlCreateWithFlags(
            ptr::null(),
            (prot_key as *const NSString).cast(),
            flags,
            &mut err,
        );
        if raw.is_null() {
            if !err.is_null() {
                let _ = Retained::<AnyObject>::from_raw(err.cast());
            }
            return Err(SecureError::Unavailable(
                "This phone can't protect it that way.".into(),
            ));
        }
        Retained::<AnyObject>::from_raw(raw.cast())
            .ok_or_else(|| SecureError::Unavailable("This phone can't protect it that way.".into()))
    }
}

impl SecureStore for Keychain {
    fn biometric(&self) -> Option<Biometric> {
        // SAFETY: `LAContext` may be created and queried on any thread. `canEvaluatePolicy`
        // must run first: `biometryType` is only set after it.
        #[allow(unsafe_code)]
        unsafe {
            let ctx = LAContext::new();
            ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .ok()?;
            match ctx.biometryType() {
                LABiometryType::FaceID => Some(Biometric::FaceId),
                LABiometryType::TouchID => Some(Biometric::TouchId),
                LABiometryType::OpticID => Some(Biometric::OpticId),
                _ => None,
            }
        }
    }

    /// Atomically stores or updates a Keychain item without deleting the previous value first:
    /// tries `SecItemAdd`, and on `errSecDuplicateItem` updates both `kSecValueData` and
    /// `kSecAttrAccessControl` in place via `SecItemUpdate` so a failed write can never wipe an
    /// existing device key.
    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError> {
        let access = create_access_control(protection)?;
        // SAFETY: `NSDictionary` is toll-free bridged to `CFDictionaryRef` and all keys/values
        // match Apple's Security.framework Keychain dictionary schema.
        #[allow(unsafe_code)]
        unsafe {
            let class_val = ns_str_obj(&kSecClassGenericPassword.to_string());
            let add_dict = NSDictionary::<NSString, AnyObject>::from_vec(
                &[
                    kSecClass,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecValueData,
                    kSecAttrAccessControl,
                ],
                vec![
                    class_val,
                    ns_str_obj(SERVICE),
                    ns_str_obj(name),
                    ns_data_obj(secret),
                    access,
                ],
            );
            let status = SecItemAdd(
                (&*add_dict as *const NSDictionary<NSString, AnyObject>).cast(),
                ptr::null_mut(),
            );
            if status == ERR_SUCCESS {
                return Ok(());
            }
            if status == ERR_DUPLICATE_ITEM {
                let update_access = create_access_control(protection)?;
                let query = NSDictionary::<NSString, AnyObject>::from_vec(
                    &[kSecClass, kSecAttrService, kSecAttrAccount],
                    vec![
                        ns_str_obj(&kSecClassGenericPassword.to_string()),
                        ns_str_obj(SERVICE),
                        ns_str_obj(name),
                    ],
                );
                let update = NSDictionary::<NSString, AnyObject>::from_vec(
                    &[kSecValueData, kSecAttrAccessControl],
                    vec![ns_data_obj(secret), update_access],
                );
                let update_status = SecItemUpdate(
                    (&*query as *const NSDictionary<NSString, AnyObject>).cast(),
                    (&*update as *const NSDictionary<NSString, AnyObject>).cast(),
                );
                return if update_status == ERR_SUCCESS {
                    Ok(())
                } else {
                    Err(error_code(update_status))
                };
            }
            Err(error_code(status))
        }
    }

    fn get(&self, name: &str, reason: &str) -> Result<Option<Vec<u8>>, SecureError> {
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(name)
            .load_data(true);
        if !reason.is_empty() {
            // SAFETY: `LAContext` is toll-free bridged with CoreFoundation; `Retained::into_raw`
            // transfers a +1 retain count to `ItemSearchOptions::authentication_context`, which
            // wraps it with `CFType::wrap_under_create_rule` and releases it on drop.
            #[allow(unsafe_code, deprecated)]
            unsafe {
                let la = LAContext::new();
                la.setLocalizedReason(&NSString::from_str(reason));
                search.authentication_context(Retained::into_raw(la).cast());
            }
        }
        match search.search() {
            Ok(results) => {
                for item in results {
                    if let SearchResult::Data(v) = item {
                        return Ok(Some(v));
                    }
                }
                Ok(None)
            }
            Err(e) if e.code() == ERR_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(error(&e)),
        }
    }

    fn remove(&self, name: &str) {
        let _ = delete_generic_password_options(options(name));
    }
}
