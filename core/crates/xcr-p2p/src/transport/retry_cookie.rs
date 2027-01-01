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

//! Stateless address cookies: a new peer must echo a cookie before the endpoint keeps any state for it.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: The frozen pure retry-cookie wire codec and pre-auth amplification
//!   accounting live in `xcr_wire_protocol::transport_frame` and are delegated/re-exported here.
//!
//! The byte counter next to the cookie is not peer state and not a handshake. It only answers
//! whether another pre-authentication datagram would send more than three times the bytes already
//! received from that address.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::transport::COOKIE_ROTATION_WINDOW;

#[cfg(test)]
pub(crate) use xcr_wire_protocol::transport_frame::{
    COOKIE_REPLY_LEN, COOKIE_REPLY_MAGIC, COOKIE_REQUEST_MAGIC, PREAUTH_AMPLIFICATION,
    PREAUTH_ZERO_RECEIVE_COOKIE_MAX,
};
pub(crate) use xcr_wire_protocol::transport_frame::{
    PreauthByteCount, PreauthSend, compute_addr_cookie, decode_cookie_reply, decode_cookie_request,
    encode_cookie_reply, encode_cookie_request,
};

/// Maximum pre-cookie `ClientRpcResponse` amplification factor (`1x`): unauthenticated remote
/// callers may never elicit more response bytes than they sent before proving return-routability.
pub const PREAUTH_RPC_RESPONSE_AMPLIFICATION: u64 = 1;

/// Exact 8-byte one-time slack allowing a 48-byte `RetryWithCookie` challenge to answer a valid
/// 40-byte unverified `ClientRpcRequest` (e.g. `GetPeers` / `GetStealthOutputsV2`) without
/// allowing any reflection amplification across repeated probes.
pub(crate) const PREAUTH_RETRY_COOKIE_CHALLENGE_SLACK: u64 = 8;

pub(crate) struct CookieSecrets {
    pub(super) current_secret: [u8; 32],
    pub(super) previous_secret: [u8; 32],
    pub(super) window_started: Instant,
}

/// Stateless HMAC/SHA-256 source-address cookie generator with automatic 60-second secret rotation.
///
/// Accepts cookies from both the active 60-second window and the immediately preceding 60-second
/// window so legitimate peers straddling a rotation boundary never fail return-routability checks.
pub struct StatelessCookieGuard {
    rotation_window: Duration,
    state: Mutex<CookieSecrets>,
}

impl Default for StatelessCookieGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StatelessCookieGuard {
    pub fn new() -> Self {
        Self::with_rotation_window(COOKIE_ROTATION_WINDOW)
    }

    pub fn with_rotation_window(rotation_window: Duration) -> Self {
        let win = rotation_window.max(Duration::from_millis(1));
        Self {
            rotation_window: win,
            state: Mutex::new(CookieSecrets {
                current_secret: xcr_crypto::os_random_32(),
                previous_secret: xcr_crypto::os_random_32(),
                window_started: Instant::now(),
            }),
        }
    }

    /// Computes the current 8-byte return-routability cookie for `src`.
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_for_at(src, Instant::now())
    }

    /// Verifies `cookie` against `src` across the current and previous rotation windows.
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.verify_cookie_at(src, cookie, Instant::now())
    }

    pub(super) fn cookie_for_at(&self, src: SocketAddr, now: Instant) -> [u8; 8] {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        compute_addr_cookie(&guard.current_secret, src)
    }

    pub(super) fn verify_cookie_at(&self, src: SocketAddr, cookie: &[u8; 8], now: Instant) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        let cur = compute_addr_cookie(&guard.current_secret, src);
        let prev = compute_addr_cookie(&guard.previous_secret, src);
        xcr_crypto::ct_eq_slice(&cur, cookie) || xcr_crypto::ct_eq_slice(&prev, cookie)
    }

    fn maybe_rotate(state: &mut CookieSecrets, rotation_window: Duration, now: Instant) {
        let elapsed = now.saturating_duration_since(state.window_started);
        if elapsed < rotation_window {
            return;
        }
        if elapsed >= rotation_window.saturating_mul(2) {
            state.previous_secret = xcr_crypto::os_random_32();
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started = now;
        } else {
            state.previous_secret = state.current_secret;
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started += rotation_window;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_cookie_wire_bytes_stay_a_20_byte_reply() {
        let reply = encode_cookie_reply([1; 8], [2; 8]);
        assert_eq!(reply.len(), 20);
        assert_eq!(reply.len(), COOKIE_REPLY_LEN);
        const {
            assert!(COOKIE_REPLY_LEN < PREAUTH_ZERO_RECEIVE_COOKIE_MAX);
        }
        assert_eq!(&reply[..4], &COOKIE_REPLY_MAGIC);
        assert_eq!(&reply[4..12], &[1; 8]);
        assert_eq!(&reply[12..], &[2; 8]);
        let request = encode_cookie_request([3; 8]);
        assert_eq!(request.len(), super::super::MAX_DATAGRAM_BYTES);
        assert_eq!(&request[..4], &COOKIE_REQUEST_MAGIC);
        assert_eq!(&request[4..12], &[3; 8]);
        assert!(request[12..].iter().all(|b| *b == 0));
    }

    #[test]
    fn a_zero_receive_retry_cookie_is_allowed_once() {
        let mut count = PreauthByteCount::default();
        assert!(count.allow(COOKIE_REPLY_LEN as u64, PreauthSend::RetryCookie));
        assert!(!count.allow(COOKIE_REPLY_LEN as u64, PreauthSend::RetryCookie));
        assert!(!count.allow(COOKIE_REPLY_LEN as u64, PreauthSend::Handshake));
        assert!(!count.allow(500, PreauthSend::Handshake));
        assert!(!count.allow(
            PREAUTH_ZERO_RECEIVE_COOKIE_MAX as u64,
            PreauthSend::RetryCookie
        ));
    }

    #[test]
    fn preauth_retry_count_allows_three_times_what_arrived_and_refuses_one_more() {
        let mut count = PreauthByteCount::default();
        count.note_received(100);
        assert!(!count.allow(301, PreauthSend::Handshake));
        assert!(count.allow(300, PreauthSend::Handshake));
        assert!(!count.allow(1, PreauthSend::RetryCookie));

        let mut tiny = PreauthByteCount::default();
        tiny.note_received(4);
        assert!(!tiny.allow(COOKIE_REPLY_LEN as u64, PreauthSend::RetryCookie));
        assert!(!tiny.allow(1_000, PreauthSend::Handshake));
    }

    #[test]
    fn preauth_refuses_when_three_times_received_does_not_fit() {
        let mut count = PreauthByteCount::default();
        count.note_received(u64::MAX / PREAUTH_AMPLIFICATION + 1);
        assert!(!count.allow(1, PreauthSend::Handshake));
    }
}
