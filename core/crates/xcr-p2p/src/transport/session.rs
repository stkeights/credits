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

use xcr_crypto::{SessionCipher, derive_resumption_session};
use xcr_primitives::Hash32;
use xcr_wire_protocol::session_machine::{
    RekeyReason, SessionGuardError, SessionNonceGuard, SessionRekeyPolicy,
};

use crate::transport::fragments::FragReplayWindow;

/// Errors produced when installing rotated key material into [`Session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRekeyError {
    /// Refused to rekey with a `SessionCipher` reusing the current `session_id`.
    SameSessionId,
    /// Refused an all-zero rekey secret (`10 F-04`).
    ZeroRekeySecret,
}

impl fmt::Display for SessionRekeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SameSessionId => {
                f.write_str("rekey cipher must carry a fresh session_id distinct from the old key")
            }
            Self::ZeroRekeySecret => f.write_str("rekey secret must be non-zero"),
        }
    }
}

impl std::error::Error for SessionRekeyError {}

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
    policy: SessionRekeyPolicy,
    rekey_epoch: u64,
    created_at: Instant,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &self.cipher.session_id)
            .field("rekey_epoch", &self.rekey_epoch)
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
            policy,
            rekey_epoch: 0,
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

    /// Rotates the active AEAD [`SessionCipher`] to freshly negotiated key material `new_cipher`
    /// at `now` (`10 F-04`), zeroizing the previous cipher's keys on drop, advancing `rekey_epoch`,
    /// and re-synchronizing [`SessionNonceGuard`] with the fresh cipher's nonce/replay state.
    ///
    /// Refuses a cipher reusing the current `session_id` so a caller can never accidentally keep
    /// encrypting under the old key material.
    pub fn complete_rekey(
        &mut self,
        new_cipher: SessionCipher,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        if new_cipher.session_id == self.cipher.session_id {
            return Err(SessionRekeyError::SameSessionId);
        }
        // Dropping the previous `SessionCipher` invokes `Drop` which zeroizes tx_key/rx_key.
        self.cipher = new_cipher;
        self.rekey_epoch = self.rekey_epoch.saturating_add(1);
        self.created_at = now;
        self.guard = SessionNonceGuard::new(self.policy, 0);
        Ok(())
    }

    /// Rotates the active AEAD session in place using a freshly handshaken [`Session`] without
    /// ever exposing the raw inner [`SessionCipher`] (`§3.4` sealed driver boundary).
    pub fn complete_rekey_from_session(
        &mut self,
        next: Session,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        self.complete_rekey(next.cipher, now)
    }

    /// Derives fresh directional AEAD keys from a freshly negotiated 32-byte `rekey_secret` and
    /// peer nonces via `xcr_crypto::derive_resumption_session` (bound to the previous `session_id`
    /// and next `rekey_epoch`), then installs them via [`Self::complete_rekey`] (`10 F-04`).
    pub fn complete_rekey_with_secret(
        &mut self,
        rekey_secret: &[u8; 32],
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        is_initiator: bool,
        now: Instant,
    ) -> Result<(), SessionRekeyError> {
        if xcr_crypto::ct_eq_slice(rekey_secret, &[0u8; 32]) {
            return Err(SessionRekeyError::ZeroRekeySecret);
        }
        let next_epoch = self.rekey_epoch.saturating_add(1);
        let mut epoch_commitment = [0u8; 32];
        epoch_commitment[..8].copy_from_slice(&next_epoch.to_le_bytes());
        epoch_commitment[8..32].copy_from_slice(&self.cipher.session_id.0[..24]);
        let new_cipher = derive_resumption_session(
            rekey_secret,
            &self.cipher.session_id,
            &Hash32(epoch_commitment),
            1,
            client_nonce,
            server_nonce,
            is_initiator,
        );
        self.complete_rekey(new_cipher, now)
    }

    /// Current rekey epoch (`0` for the initial handshake cipher, incremented on each key swap).
    #[inline]
    #[must_use]
    pub const fn rekey_epoch(&self) -> u64 {
        self.rekey_epoch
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
    /// Monotonic floor preserving strictly increasing `XQ02` packet numbers across idle resets (`10 F-16`).
    tx_seq_floor: u64,
    /// Last emitted `XQ02` packet number for this peer.
    last_tx_seq: u64,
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
    /// Optional explicit expected `XQ02` `connection_id` for AEAD-authenticated receive routing (`C-C09`).
    pub(super) expected_connection_id: Option<u64>,
    /// Optional `(session_id, rx_key)` ChaCha20-Poly1305 AEAD receive authentication material for
    /// single-datagram `XQ02` `P2pEncryptedMesh` priority verification (`C-C09`).
    pub(super) aead_rx_auth: Option<([u8; 32], [u8; 32])>,
    /// Per-peer outbound `XQF3` fragment `message_id` counter (`10 F-02`), preventing >128-peer
    /// fanout broadcasts from advancing a single peer's 128-ID `FragReplayWindow` by >128.
    next_xqf3_msg_id: u64,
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
        if let Some((ref mut sid, ref mut rx_key)) = self.aead_rx_auth {
            xcr_crypto::zeroize_bytes(sid);
            xcr_crypto::zeroize_bytes(rx_key);
        }
    }
}

fn random_initial_frag_id() -> u64 {
    let mut b = [0u8; 8];
    xcr_crypto::os_random_fill(&mut b);
    u64::from_le_bytes(b)
}

impl PeerSession {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            guard: SessionNonceGuard::new(SessionRekeyPolicy::default(), 0),
            created_at: now,
            tx_seq_floor: 0,
            last_tx_seq: 0,
            established: false,
            protected: false,
            committee: false,
            last_active: now,
            frag_tx_key: None,
            frag_rx_key: None,
            expected_connection_id: None,
            aead_rx_auth: None,
            next_xqf3_msg_id: random_initial_frag_id(),
            frag_replay: FragReplayWindow::default(),
            send_cookie: None,
            cookie_requested: None,
        }
    }

    /// Allocates the next per-peer outbound `XQF3` fragment `message_id` (`10 F-02`).
    #[inline]
    pub(super) fn alloc_xqf3_msg_id(&mut self) -> u64 {
        let id = self.next_xqf3_msg_id;
        self.next_xqf3_msg_id = id.wrapping_add(1);
        id
    }

    /// Allocates the next strictly monotonic 1-RTT transport packet number via
    /// [`SessionNonceGuard`], rolling the transport epoch cleanly if a long-lived UDP socket
    /// crosses a rekey or idle boundary without ever stepping backwards (`10 F-16`).
    pub(super) fn next_tx_seq(&mut self, now: Instant) -> u64 {
        self.last_active = now;
        let now_ms = elapsed_ms(self.created_at, now);
        let local_seq = match self.guard.next_send_nonce(now_ms) {
            Ok(seq) => seq,
            Err(SessionGuardError::RekeyRequired(_)) => {
                self.guard.complete_rekey(now_ms);
                self.guard.next_send_nonce(now_ms).unwrap_or(1)
            }
            Err(SessionGuardError::IdleExpired | SessionGuardError::NonceExhausted) => {
                self.tx_seq_floor = self.last_tx_seq;
                self.created_at = now;
                self.guard = SessionNonceGuard::new(SessionRekeyPolicy::default(), 0);
                self.guard.next_send_nonce(0).unwrap_or(1)
            }
            Err(_) => 1,
        };
        let wire_seq = self
            .tx_seq_floor
            .saturating_add(local_seq)
            .max(self.last_tx_seq.saturating_add(1));
        self.last_tx_seq = wire_seq;
        wire_seq
    }

    /// Resets the transport session guard and per-peer `XQF3` fragment counter when new session
    /// keys are installed or cleared.
    pub(super) fn reset_guard(&mut self, now: Instant) {
        self.tx_seq_floor = self.last_tx_seq;
        self.created_at = now;
        self.last_active = now;
        self.guard = SessionNonceGuard::new(SessionRekeyPolicy::default(), 0);
        self.next_xqf3_msg_id = random_initial_frag_id();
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

        // Mandatory packet-limit rekey after 3 packets; completing rekey MUST actually rotate
        // SessionCipher keys (`10 F-04`), never merely reset the guard while keeping the old key!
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
        let rekey_at = t0 + Duration::from_millis(40);
        // Reject reusing the same session_id or an all-zero secret:
        assert_eq!(
            alice.complete_rekey(
                SessionCipher::new(alice.session_id(), [0x99; 32], [0x88; 32]),
                rekey_at,
            ),
            Err(SessionRekeyError::SameSessionId)
        );
        assert_eq!(
            alice.complete_rekey_with_secret(&[0u8; 32], &[1u8; 32], &[2u8; 32], true, rekey_at),
            Err(SessionRekeyError::ZeroRekeySecret)
        );

        let old_sid = alice.session_id();
        let rekey_secret = [0xab; 32];
        let c_nonce = [0xcd; 32];
        let s_nonce = [0xef; 32];
        alice
            .complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, true, rekey_at)
            .unwrap();
        assert_ne!(alice.session_id(), old_sid, "rekey must rotate session_id");
        assert_eq!(alice.rekey_epoch(), 1);
        assert_eq!(alice.packets_since_rekey(), 0);
        let p4 = alice
            .seal(b"msg-4", t0 + Duration::from_millis(45))
            .unwrap();
        // Ciphertext/tag under the new key MUST strictly differ from epoch-0 ciphertext on the
        // same plaintext/nonce (`p1` was nonce 1 with epoch-0 key; `p4` is nonce 1 with epoch-1).
        let p1_same_pt = Session::new(
            SessionCipher::new(Hash32([0x5a; 32]), [0x11; 32], [0x22; 32]),
            policy,
            t0,
        )
        .seal(b"msg-4", t0)
        .unwrap();
        assert_ne!(
            p4, p1_same_pt,
            "post-rekey ciphertext MUST strictly change (not reuse old SessionCipher key!)"
        );
        // Unrotated Bob still holding epoch-0 key MUST fail to open Alice's post-rekey packet!
        assert_eq!(
            bob.open(&p4, t0 + Duration::from_millis(50)),
            Err(SessionOpenError::Guard(SessionGuardError::ReplayDuplicate))
        );
        // Even a fresh unrotated cipher with epoch-0 key fails AEAD auth on `p4`!
        let mut unrotated_bob = Session::new(
            SessionCipher::new(Hash32([0x5a; 32]), [0x22; 32], [0x11; 32]),
            policy,
            t0,
        );
        assert_eq!(
            unrotated_bob.open(&p4, t0 + Duration::from_millis(50)),
            Err(SessionOpenError::AeadAuthFailed)
        );

        // Once Bob rotates with the matching rekey secret, Bob opens `p4` cleanly and rejects
        // epoch-0 packets (`p1`) with AEAD auth failure!
        bob.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, false, rekey_at)
            .unwrap();
        assert_eq!(bob.session_id(), alice.session_id());
        assert_eq!(
            bob.open(&p1, t0 + Duration::from_millis(48)),
            Err(SessionOpenError::AeadAuthFailed)
        );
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

    #[test]
    fn session_complete_rekey_from_session_rotates_keys_without_cipher_escape_hatch() {
        let t0 = Instant::now();
        let policy = SessionRekeyPolicy::default();
        let (mut alice, mut bob) = session_pair(policy, t0);

        let next_sid = Hash32([0x99; 32]);
        let next_alice = Session::new(
            SessionCipher::new(next_sid, [0x33; 32], [0x44; 32]),
            policy,
            t0,
        );
        let next_bob = Session::new(
            SessionCipher::new(next_sid, [0x44; 32], [0x33; 32]),
            policy,
            t0,
        );

        let t1 = t0 + Duration::from_secs(5);
        alice.complete_rekey_from_session(next_alice, t1).unwrap();
        bob.complete_rekey_from_session(next_bob, t1).unwrap();
        assert_eq!(alice.rekey_epoch(), 1);
        assert_eq!(alice.session_id(), next_sid);

        let sealed = alice.seal(b"sealed-rekey-msg", t1).unwrap();
        assert_eq!(bob.open(&sealed, t1).unwrap(), b"sealed-rekey-msg");

        // Reusing the same session_id fails closed.
        let dup = Session::new(
            SessionCipher::new(next_sid, [0x55; 32], [0x66; 32]),
            policy,
            t1,
        );
        assert_eq!(
            alice.complete_rekey_from_session(dup, t1),
            Err(SessionRekeyError::SameSessionId)
        );
    }
}
