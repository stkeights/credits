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

//! Per-peer session state: AEAD seal/open and `Instant` clock adapter over `xcr-protocol`'s pure
//! session nonce, anti-replay, rekey, and idle-timeout state machine.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Outbound monotonic nonce allocation, 1,024-packet sliding anti-replay
//!   window, mandatory rekey thresholds, and idle-timeout rules live solely in
//!   `xcr_wire_protocol::session_machine::{SessionNonceGuard, SessionRekeyPolicy}` and are
//!   delegated here; only `Instant` -> elapsed `u64` ms conversion, AEAD seal/open, and OS
//!   transport session metadata remain in `xcr-p2p`.

use std::fmt;
use std::time::Instant;

use xcr_crypto::SessionCipher;
use xcr_primitives::Hash32;
use xcr_wire_protocol::session_machine::{
    RekeyReason, SessionGuardError, SessionNonceGuard, SessionRekeyPolicy,
};

use crate::transport::fragments::FragReplayWindow;

/// Converts an OS [`Instant`] into monotonic elapsed milliseconds since `origin`.
#[inline]
fn elapsed_ms(origin: Instant, now: Instant) -> u64 {
    now.saturating_duration_since(origin)
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Errors produced when opening an encrypted packet through [`Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOpenError {
    /// Session idle-expiry, zero-nonce, or 1,024-packet sliding anti-replay guard rejected the packet.
    Guard(SessionGuardError),
    /// Packet is shorter than the minimum 24-byte `[nonce: 8B][tag: 16B]` AEAD frame.
    MalformedPacket,
    /// ChaCha20-Poly1305 authentication failed.
    AeadAuthFailed,
}

impl fmt::Display for SessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Guard(err) => err.fmt(f),
            Self::MalformedPacket => f.write_str("encrypted session packet is malformed"),
            Self::AeadAuthFailed => f.write_str("session AEAD authentication failed"),
        }
    }
}

impl std::error::Error for SessionOpenError {}

/// Authenticated peer AEAD session pairing [`SessionCipher`] with `xcr-protocol`'s pure
/// [`SessionNonceGuard`] for outbound nonce tracking, 1,024-packet sliding anti-replay window,
/// mandatory rekey checks, and idle-timeout enforcement.
pub struct Session {
    cipher: SessionCipher,
    guard: SessionNonceGuard,
    created_at: Instant,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &self.cipher.session_id)
            .field("rekey_epoch", &self.guard.rekey_epoch())
            .field("packets_since_rekey", &self.guard.packets_since_rekey())
            .field("highest_rx_nonce", &self.guard.highest_rx_nonce())
            .finish()
    }
}

impl Session {
    /// Wraps `cipher` under `policy` starting at monotonic `now`.
    #[must_use]
    pub fn new(cipher: SessionCipher, policy: SessionRekeyPolicy, now: Instant) -> Self {
        Self {
            cipher,
            guard: SessionNonceGuard::new(policy, 0),
            created_at: now,
        }
    }

    /// Wraps `cipher` under [`SessionRekeyPolicy::default`] starting at monotonic `now`.
    #[must_use]
    pub fn with_default_policy(cipher: SessionCipher, now: Instant) -> Self {
        Self::new(cipher, SessionRekeyPolicy::default(), now)
    }

    /// Session identifier shared by both peers.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> Hash32 {
        self.cipher.session_id
    }

    /// Returns whether the session is idle-expired at `now` per [`SessionNonceGuard::is_idle`].
    #[inline]
    #[must_use]
    pub fn is_idle(&self, now: Instant) -> bool {
        self.guard.is_idle(elapsed_ms(self.created_at, now))
    }

    /// Returns the mandatory rekey reason at `now`, if any, per [`SessionNonceGuard::needs_rekey`].
    #[inline]
    #[must_use]
    pub fn needs_rekey(&self, now: Instant) -> Option<RekeyReason> {
        self.guard.needs_rekey(elapsed_ms(self.created_at, now))
    }

    /// Records completion of a key ratchet at `now`, resetting per-key packet/age limits while
    /// preserving strictly monotonic nonces.
    #[inline]
    pub fn complete_rekey(&mut self, now: Instant) {
        self.guard.complete_rekey(elapsed_ms(self.created_at, now));
    }

    /// Current rekey epoch tracked by [`SessionNonceGuard`].
    #[inline]
    #[must_use]
    pub const fn rekey_epoch(&self) -> u64 {
        self.guard.rekey_epoch()
    }

    /// Number of packets sent since the current key epoch began.
    #[inline]
    #[must_use]
    pub const fn packets_since_rekey(&self) -> u64 {
        self.guard.packets_since_rekey()
    }

    /// Highest authenticated inbound nonce accepted so far.
    #[inline]
    #[must_use]
    pub const fn highest_rx_nonce(&self) -> u64 {
        self.guard.highest_rx_nonce()
    }

    /// Read-only view of the underlying `xcr-protocol` [`SessionNonceGuard`].
    #[inline]
    #[must_use]
    pub const fn guard(&self) -> &SessionNonceGuard {
        &self.guard
    }

    /// Read-only view of the underlying [`SessionCipher`].
    #[inline]
    #[must_use]
    pub const fn cipher(&self) -> &SessionCipher {
        &self.cipher
    }

    /// Consumes this wrapper and returns the inner [`SessionCipher`].
    #[inline]
    #[must_use]
    pub fn into_cipher(self) -> SessionCipher {
        self.cipher
    }

    /// Allocates the next outbound nonce through [`SessionNonceGuard::next_send_nonce`] (enforcing
    /// idle timeout and mandatory rekey limits) and seals `plaintext` with ChaCha20-Poly1305.
    pub fn seal(&mut self, plaintext: &[u8], now: Instant) -> Result<Vec<u8>, SessionGuardError> {
        let expected_nonce = self
            .guard
            .next_send_nonce(elapsed_ms(self.created_at, now))?;
        let sealed = self
            .cipher
            .try_seal(plaintext)
            .ok_or(SessionGuardError::NonceExhausted)?;
        debug_assert_eq!(
            sealed[..8]
                .try_into()
                .map(u64::from_le_bytes)
                .unwrap_or_default(),
            expected_nonce
        );
        Ok(sealed)
    }

    /// Checks idle timeout and the 1,024-packet sliding anti-replay window via
    /// [`SessionNonceGuard::check_rx_nonce`] before AEAD decryption, decrypts with
    /// [`SessionCipher::open`], and commits the authenticated nonce via
    /// [`SessionNonceGuard::accept_rx_nonce`].
    pub fn open(&mut self, packet: &[u8], now: Instant) -> Result<Vec<u8>, SessionOpenError> {
        let now_ms = elapsed_ms(self.created_at, now);
        if self.guard.is_idle(now_ms) {
            return Err(SessionOpenError::Guard(SessionGuardError::IdleExpired));
        }
        if packet.len() < 24 {
            return Err(SessionOpenError::MalformedPacket);
        }
        let nonce_bytes: [u8; 8] = packet[..8]
            .try_into()
            .map_err(|_| SessionOpenError::MalformedPacket)?;
        let nonce = u64::from_le_bytes(nonce_bytes);
        self.guard
            .check_rx_nonce(nonce)
            .map_err(SessionOpenError::Guard)?;
        let plaintext = self
            .cipher
            .open(packet)
            .ok_or(SessionOpenError::AeadAuthFailed)?;
        self.guard
            .accept_rx_nonce(nonce, now_ms)
            .map_err(SessionOpenError::Guard)?;
        Ok(plaintext)
    }
}

/// Transport-layer per-peer entry owned by [`super::DatagramEndpoint`], delegating monotonic
/// 1-RTT packet numbering and idle/rekey tracking to [`SessionNonceGuard`].
pub(crate) struct PeerSession {
    guard: SessionNonceGuard,
    created_at: Instant,
    pub(super) established: bool,
    /// Never evicted to make room for another peer: a long-standing peer the node keeps as an
    /// anchor ([`super::DatagramEndpoint::set_peer_protected`]).
    pub(super) protected: bool,
    /// Active BFT committee validator (`[S3-07]`, `[S3-14]`): receives dedicated priority UDP
    /// receive queue slots, isolated `16 MiB` reassembly pool, and eviction immunity.
    pub(super) committee: bool,
    pub(super) last_active: Instant,
    /// Directional per-session `XQF3` fragment authentication key for outbound datagrams (`M-1`).
    pub(super) frag_tx_key: Option<[u8; 32]>,
    /// Directional per-session `XQF3` fragment authentication key for inbound datagrams (`M-1`).
    pub(super) frag_rx_key: Option<[u8; 32]>,
    /// Sliding 128-bit replay window tracking completed `XQF3` `message_id`s (`M-1`).
    pub(super) frag_replay: FragReplayWindow,
    /// The return-routability cookie this peer handed us, and when: echoed in every fragment we
    /// send it, and readable through [`super::DatagramEndpoint::peer_cookie`].
    pub(super) send_cookie: Option<([u8; 8], Instant)>,
    /// When we last asked this peer for a cookie, so a dialler can't flood it with requests.
    pub(super) cookie_requested: Option<Instant>,
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.frag_tx_key {
            xcr_crypto::zeroize_bytes(key);
        }
        if let Some(ref mut key) = self.frag_rx_key {
            xcr_crypto::zeroize_bytes(key);
        }
    }
}

impl PeerSession {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            guard: SessionNonceGuard::new(SessionRekeyPolicy::default(), 0),
            created_at: now,
            established: false,
            protected: false,
            committee: false,
            last_active: now,
            frag_tx_key: None,
            frag_rx_key: None,
            frag_replay: FragReplayWindow::default(),
            send_cookie: None,
            cookie_requested: None,
        }
    }

    /// Allocates the next strictly monotonic 1-RTT transport packet number via
    /// [`SessionNonceGuard`], rolling the transport epoch cleanly if a long-lived UDP socket
    /// crosses a rekey or idle boundary.
    pub(super) fn next_tx_seq(&mut self, now: Instant) -> u64 {
        self.last_active = now;
        let now_ms = elapsed_ms(self.created_at, now);
        match self.guard.next_send_nonce(now_ms) {
            Ok(seq) => seq,
            Err(SessionGuardError::RekeyRequired(_)) => {
                self.guard.complete_rekey(now_ms);
                self.guard.next_send_nonce(now_ms).unwrap_or(1)
            }
            Err(SessionGuardError::IdleExpired | SessionGuardError::NonceExhausted) => {
                self.reset_guard(now);
                self.guard.next_send_nonce(0).unwrap_or(1)
            }
            Err(_) => 1,
        }
    }

    /// Resets the transport session guard when new session keys are installed or cleared.
    pub(super) fn reset_guard(&mut self, now: Instant) {
        self.created_at = now;
        self.last_active = now;
        self.guard = SessionNonceGuard::new(SessionRekeyPolicy::default(), 0);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use xcr_wire_protocol::session_machine::SESSION_REPLAY_WINDOW_PACKETS;

    use super::*;

    fn session_pair(policy: SessionRekeyPolicy, t0: Instant) -> (Session, Session) {
        let sid = Hash32([0x5a; 32]);
        let k_ab = [0x11; 32];
        let k_ba = [0x22; 32];
        let alice = Session::new(SessionCipher::new(sid, k_ab, k_ba), policy, t0);
        let bob = Session::new(SessionCipher::new(sid, k_ba, k_ab), policy, t0);
        (alice, bob)
    }

    #[test]
    fn session_enforces_replay_window_rekey_and_idle_timeout_via_session_machine() {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 3,
            max_key_age_ms: 5_000,
            idle_timeout_ms: 10_000,
        };
        let (mut alice, mut bob) = session_pair(policy, t0);

        // Seal & open roundtrip with duplicate replay rejection.
        let p1 = alice.seal(b"msg-1", t0).unwrap();
        let p2 = alice
            .seal(b"msg-2", t0 + Duration::from_millis(10))
            .unwrap();
        let p3 = alice
            .seal(b"msg-3", t0 + Duration::from_millis(20))
            .unwrap();
        assert_eq!(
            bob.open(&p2, t0 + Duration::from_millis(20)).unwrap(),
            b"msg-2"
        );
        assert_eq!(
            bob.open(&p1, t0 + Duration::from_millis(25)).unwrap(),
            b"msg-1"
        );
        assert_eq!(
            bob.open(&p1, t0 + Duration::from_millis(30)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );
        assert_eq!(
            bob.open(&p3, t0 + Duration::from_millis(35)).unwrap(),
            b"msg-3"
        );
        assert_eq!(bob.highest_rx_nonce(), 3);

        // Mandatory packet-limit rekey after 3 packets; completing rekey unlocks further sends.
        assert_eq!(
            alice.needs_rekey(t0 + Duration::from_millis(30)),
            Some(RekeyReason::PacketLimitReached)
        );
        assert_eq!(
            alice.seal(b"msg-4", t0 + Duration::from_millis(30)),
            Err(SessionGuardError::RekeyRequired(
                RekeyReason::PacketLimitReached
            ))
        );
        alice.complete_rekey(t0 + Duration::from_millis(40));
        assert_eq!(alice.rekey_epoch(), 1);
        assert_eq!(alice.packets_since_rekey(), 0);
        let p4 = alice
            .seal(b"msg-4", t0 + Duration::from_millis(45))
            .unwrap();
        assert_eq!(
            bob.open(&p4, t0 + Duration::from_millis(50)).unwrap(),
            b"msg-4"
        );

        // Mandatory key-age rekey after 5s.
        let aged = t0 + Duration::from_millis(5_040);
        assert_eq!(alice.needs_rekey(aged), Some(RekeyReason::KeyAgeElapsed));
        assert_eq!(
            alice.seal(b"aged", aged),
            Err(SessionGuardError::RekeyRequired(RekeyReason::KeyAgeElapsed))
        );

        // Idle timeout after 10s without activity rejects both seal and open.
        let idle = t0 + Duration::from_millis(20_000);
        assert!(alice.is_idle(idle));
        assert!(bob.is_idle(idle));
        assert_eq!(
            alice.seal(b"late", idle),
            Err(SessionGuardError::IdleExpired)
        );
        assert_eq!(
            bob.open(&p4, idle),
            Err(SessionOpenError::Guard(SessionGuardError::IdleExpired))
        );
    }

    #[test]
    fn session_enforces_1024_packet_sliding_window_boundary() {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 10_000,
            max_key_age_ms: 60_000,
            idle_timeout_ms: 60_000,
        };
        let (mut alice, mut bob) = session_pair(policy, t0);

        let first = alice.seal(b"first", t0).unwrap();
        let mut latest = Vec::new();
        for _ in 0..SESSION_REPLAY_WINDOW_PACKETS {
            latest = alice.seal(b"advance", t0).unwrap();
        }
        // Advancing highest_rx_nonce to 1 + SESSION_REPLAY_WINDOW_PACKETS pushes nonce 1 out of window.
        assert_eq!(bob.open(&latest, t0).unwrap(), b"advance");
        assert_eq!(
            bob.open(&first, t0),
            Err(SessionOpenError::Guard(
                SessionGuardError::ReplayOutOfWindow
            ))
        );
    }
}
