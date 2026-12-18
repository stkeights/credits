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
//! The byte counter next to the cookie is not peer state and not a handshake. It only answers
//! whether another pre-authentication datagram would send more than three times the bytes already
//! received from that address.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::transport::{COOKIE_ROTATION_WINDOW, MAX_DATAGRAM_BYTES};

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

pub(crate) fn compute_addr_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; 8] {
    let src = crate::transport::canonical_peer_addr(src);
    let mut addr_buf = [0u8; 19];
    let addr_len = match src {
        SocketAddr::V4(v4) => {
            addr_buf[0] = 4;
            addr_buf[1..5].copy_from_slice(&v4.ip().octets());
            addr_buf[5..7].copy_from_slice(&v4.port().to_le_bytes());
            7
        }
        SocketAddr::V6(v6) => {
            addr_buf[0] = 6;
            addr_buf[1..17].copy_from_slice(&v6.ip().octets());
            addr_buf[17..19].copy_from_slice(&v6.port().to_le_bytes());
            19
        }
    };
    let digest = xcr_crypto::domain_hash(
        "XCR.NET.STATELESS_COOKIE.V1",
        &[secret, &addr_buf[..addr_len]],
    );
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.0[..8]);
    out
}

/// `XQC1`: a cookie request. Magic, the requester's own cookie for the responder (which the
/// reply echoes, so the requester can tell a genuine reply from a forged one without keeping
/// any state), then zeros up to exactly [`MAX_DATAGRAM_BYTES`]: a sender with a forged source
/// address makes the responder send far less than it sent itself.
pub(crate) const COOKIE_REQUEST_MAGIC: [u8; 4] = *b"XQC1";
/// `XQR1`: a cookie reply (magic, echo, cookie): 20 bytes. A responder sends it, keeping no
/// state, for a cookie request and for a full-size first fragment that came without a valid
/// cookie.
pub(crate) const COOKIE_REPLY_MAGIC: [u8; 4] = *b"XQR1";
pub(crate) const COOKIE_REPLY_LEN: usize = 4 + 8 + 8;

/// A retry cookie sent before any byte has arrived from that address must be shorter than this.
pub(crate) const PREAUTH_ZERO_RECEIVE_COOKIE_MAX: usize = 100;
const _: () = assert!(COOKIE_REPLY_LEN < PREAUTH_ZERO_RECEIVE_COOKIE_MAX);

/// Bytes that may be sent to an unauthenticated address for each byte received from it.
pub(crate) const PREAUTH_AMPLIFICATION: u64 = 3;

pub(crate) fn encode_cookie_request(requester_cookie: [u8; 8]) -> Vec<u8> {
    let mut out = vec![0u8; MAX_DATAGRAM_BYTES];
    out[..4].copy_from_slice(&COOKIE_REQUEST_MAGIC);
    out[4..12].copy_from_slice(&requester_cookie);
    out
}

/// The requester's cookie in a cookie request: exactly one full datagram, padded with zeros.
pub(crate) fn decode_cookie_request(datagram: &[u8]) -> Option<[u8; 8]> {
    if datagram.len() != MAX_DATAGRAM_BYTES
        || datagram[..4] != COOKIE_REQUEST_MAGIC
        || datagram[12..].iter().any(|&b| b != 0)
    {
        return None;
    }
    datagram[4..12].try_into().ok()
}

pub(crate) fn encode_cookie_reply(echo: [u8; 8], cookie: [u8; 8]) -> [u8; COOKIE_REPLY_LEN] {
    let mut out = [0u8; COOKIE_REPLY_LEN];
    out[..4].copy_from_slice(&COOKIE_REPLY_MAGIC);
    out[4..12].copy_from_slice(&echo);
    out[12..].copy_from_slice(&cookie);
    out
}

/// `(echo, cookie)` from a cookie reply.
pub(crate) fn decode_cookie_reply(datagram: &[u8]) -> Option<([u8; 8], [u8; 8])> {
    if datagram.len() != COOKIE_REPLY_LEN || datagram[..4] != COOKIE_REPLY_MAGIC {
        return None;
    }
    Some((
        datagram[4..12].try_into().ok()?,
        datagram[12..].try_into().ok()?,
    ))
}

/// What a pre-authentication send is. The cookie is the only datagram allowed when nothing
/// has been received yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PreauthSend {
    RetryCookie,
    Handshake,
    /// Unverified non-loopback `ClientRpcResponse` (`H-2`): capped at `3 * received`, with a
    /// strict single-datagram allowance (`<= 160 B`, `<= 5 * received`) solely for tiny
    /// fixed-size status/telemetry probes (`GetStatus`, `GetNetworkTelemetry`) when at least
    /// one request datagram was received.
    RpcResponse,
}

/// Maximum wire bytes of a single tiny unverified RPC probe reply (`Status` = 131 B,
/// `NetworkTelemetry` = 143 B) permitted before return-routability cookie verification (`H-2`).
pub(crate) const PREAUTH_TINY_RPC_PROBE_MAX: u64 = 160;
/// Amplification bound for tiny fixed-size probe replies (`<= 160 B`).
pub(crate) const PREAUTH_TINY_RPC_PROBE_AMPLIFICATION: u64 = 5;

/// Bytes received from one unverified address, and bytes already sent back, before the
/// handshake completes. This is a pair of counters: it does not allocate handshake state.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PreauthByteCount {
    received: u64,
    sent: u64,
    zero_receive_cookie: bool,
}

impl PreauthByteCount {
    pub(crate) fn note_received(&mut self, nbytes: u64) {
        self.received = self.received.saturating_add(nbytes);
    }

    /// `true` when `outgoing` bytes may be sent.
    ///
    /// After at least one byte has arrived, the send is allowed when
    /// `sent + outgoing <= 3 * received` (or for a tiny single-datagram `RpcResponse` probe
    /// `<= 160 B`, when `sent + outgoing <= 5 * received`). With nothing received, the only
    /// allowed send is one retry cookie strictly shorter than [`PREAUTH_ZERO_RECEIVE_COOKIE_MAX`].
    /// A refused send does not change the counters.
    pub(crate) fn allow(&mut self, outgoing: u64, kind: PreauthSend) -> bool {
        if outgoing == 0 {
            return true;
        }
        if self.received == 0 {
            let first_cookie = kind == PreauthSend::RetryCookie
                && !self.zero_receive_cookie
                && outgoing < PREAUTH_ZERO_RECEIVE_COOKIE_MAX as u64;
            if !first_cookie {
                return false;
            }
            self.zero_receive_cookie = true;
            self.sent = self.sent.saturating_add(outgoing);
            return true;
        }
        let Some(sum) = self.sent.checked_add(outgoing) else {
            return false;
        };
        let factor = if kind == PreauthSend::RpcResponse && outgoing <= PREAUTH_TINY_RPC_PROBE_MAX {
            PREAUTH_TINY_RPC_PROBE_AMPLIFICATION
        } else {
            PREAUTH_AMPLIFICATION
        };
        let fits = match self.received.checked_mul(factor) {
            Some(limit) => sum <= limit,
            // Multiple of `received` does not fit. Allowing the send would drop the cap.
            None => false,
        };
        if fits {
            self.sent = sum;
        }
        fits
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
