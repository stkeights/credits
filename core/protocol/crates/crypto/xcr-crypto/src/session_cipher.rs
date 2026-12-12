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

//! Replay-windowed directional ChaCha20-Poly1305 transport session cipher with symmetric chain
//! key ratcheting (`SessionCipher`).

use xcr_primitives::Hash32;

use crate::domain_hash::domain_hash;
use crate::zeroize::zeroize_bytes;

pub const REPLAY_WINDOW_PACKETS: u64 = 1_024;

/// Automatic symmetric chain-ratchet interval (`2^20 = 1,048,576` packets per key epoch).
pub const REKEY_INTERVAL: u64 = 1 << 20;

/// Maximum forward epoch jump accepted on a single unauthenticated datagram before Poly1305 check.
const MAX_SKIPPED_REKEY_EPOCHS: u64 = 4;

#[inline]
fn ratchet_session_key(session_id: &Hash32, current_key: &[u8; 32], next_epoch: u64) -> [u8; 32] {
    domain_hash(
        "XCR.P2P.SESSION_REKEY.V1",
        &[
            session_id.as_bytes(),
            current_key,
            &next_epoch.to_le_bytes(),
        ],
    )
    .0
}

/// Directional AEAD session cipher with a 1,024-packet (`[u64; 16]`) anti-replay sliding window
/// and automatic forward-secret symmetric key ratcheting every `REKEY_INTERVAL` (`1 << 20`) packets.
#[derive(Clone, Debug)]
pub struct SessionCipher {
    pub session_id: Hash32,
    tx_key: [u8; 32],
    tx_epoch: u64,
    rx_key: [u8; 32],
    rx_epoch: u64,
    prev_rx_key: Option<(u64, [u8; 32])>,
    next_tx_nonce: u64,
    highest_rx_nonce: u64,
    rx_window_bitmap: [u64; 16],
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tx_key);
        zeroize_bytes(&mut self.rx_key);
        if let Some((_, ref mut prev)) = self.prev_rx_key {
            zeroize_bytes(prev);
        }
    }
}

impl SessionCipher {
    pub const fn new(session_id: Hash32, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            session_id,
            tx_key,
            tx_epoch: 0,
            rx_key,
            rx_epoch: 0,
            prev_rx_key: None,
            next_tx_nonce: 1,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    #[inline]
    fn advance_tx_ratchet(&mut self, target_epoch: u64) {
        while self.tx_epoch < target_epoch {
            let next_epoch = self.tx_epoch + 1;
            let next_key = ratchet_session_key(&self.session_id, &self.tx_key, next_epoch);
            crate::zeroize_slice(&mut self.tx_key[..]);
            self.tx_key = next_key;
            self.tx_epoch = next_epoch;
        }
    }

    /// Encrypts `plaintext` into `[nonce: 8B][ciphertext: NB][tag: 16B]` with
    /// ChaCha20-Poly1305 (RFC 8439). The 12-byte AEAD nonce is four zero bytes then the
    /// packet nonce, and the session id is the associated data, so a packet can't be moved
    /// between sessions.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = self.next_tx_nonce;
        self.next_tx_nonce = self.next_tx_nonce.wrapping_add(1);
        let target_epoch = nonce / REKEY_INTERVAL;
        if target_epoch > self.tx_epoch {
            self.advance_tx_ratchet(target_epoch);
        }

        let mut out = Vec::with_capacity(24 + plaintext.len());
        out.extend_from_slice(&nonce.to_le_bytes());
        out.extend_from_slice(plaintext);
        let tag = crate::chacha20poly1305::seal_in_place(
            &self.tx_key,
            &aead_nonce(nonce),
            self.session_id.as_bytes(),
            &mut out[8..],
        );
        out.extend_from_slice(&tag);
        out
    }

    /// Authenticates, checks the 1,024-packet anti-replay window, ratchets across `REKEY_INTERVAL`
    /// boundaries without an extra RTT, and decrypts `packet`.
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 24 {
            return None;
        }
        let nonce = u64::from_le_bytes(packet[0..8].try_into().ok()?);
        if nonce == 0 {
            return None;
        }
        let ct_end = packet.len() - 16;
        let tag: [u8; 16] = packet[ct_end..].try_into().ok()?;

        // 1. Check 1,024-packet anti-replay window BEFORE mutating state:
        if nonce <= self.highest_rx_nonce {
            let delta = self.highest_rx_nonce - nonce;
            if delta >= REPLAY_WINDOW_PACKETS {
                return None;
            }
            let word = (delta >> 6) as usize;
            let bit = delta & 63;
            if ((self.rx_window_bitmap[word] >> bit) & 1) == 1 {
                return None; // Replay!
            }
        }

        // 2. Resolve epoch key without mutating state until Poly1305 tag succeeds:
        let pkt_epoch = nonce / REKEY_INTERVAL;
        let mut stepped_prev: Option<(u64, [u8; 32])> = None;
        let candidate_key = if pkt_epoch == self.rx_epoch {
            self.rx_key
        } else if pkt_epoch < self.rx_epoch {
            let (prev_ep, prev_k) = self.prev_rx_key?;
            if prev_ep != pkt_epoch {
                return None;
            }
            prev_k
        } else {
            if pkt_epoch - self.rx_epoch > MAX_SKIPPED_REKEY_EPOCHS {
                return None;
            }
            let mut cur_ep = self.rx_epoch;
            let mut cur_k = self.rx_key;
            while cur_ep < pkt_epoch {
                let next_ep = cur_ep + 1;
                let next_k = ratchet_session_key(&self.session_id, &cur_k, next_ep);
                if next_ep == pkt_epoch {
                    stepped_prev = Some((cur_ep, cur_k));
                } else {
                    crate::zeroize_slice(&mut cur_k[..]);
                }
                cur_k = next_k;
                cur_ep = next_ep;
            }
            cur_k
        };

        let mut plaintext = packet[8..ct_end].to_vec();
        if !crate::chacha20poly1305::open_in_place(
            &candidate_key,
            &aead_nonce(nonce),
            self.session_id.as_bytes(),
            &mut plaintext,
            &tag,
        ) {
            return None;
        }

        // 3. Commit ratcheted key epoch (only after authentication):
        if pkt_epoch > self.rx_epoch {
            if let Some((_, ref mut old_prev)) = self.prev_rx_key {
                crate::zeroize_slice(&mut old_prev[..]);
            }
            self.prev_rx_key = stepped_prev;
            crate::zeroize_slice(&mut self.rx_key[..]);
            self.rx_key = candidate_key;
            self.rx_epoch = pkt_epoch;
        }

        // 4. Update sliding 1,024-bit (`[u64; 16]`) replay bitmap:
        if nonce > self.highest_rx_nonce {
            let shift = nonce - self.highest_rx_nonce;
            if shift >= REPLAY_WINDOW_PACKETS {
                self.rx_window_bitmap = [0u64; 16];
                self.rx_window_bitmap[0] = 1;
            } else {
                let word_shift = (shift >> 6) as usize;
                let bit_shift = (shift & 63) as u32;
                for i in (0..16).rev() {
                    if i < word_shift {
                        self.rx_window_bitmap[i] = 0;
                    } else {
                        let mut v = self.rx_window_bitmap[i - word_shift] << bit_shift;
                        if bit_shift > 0 && i > word_shift {
                            v |= self.rx_window_bitmap[i - word_shift - 1] >> (64 - bit_shift);
                        }
                        self.rx_window_bitmap[i] = v;
                    }
                }
                self.rx_window_bitmap[0] |= 1;
            }
            self.highest_rx_nonce = nonce;
        } else {
            let delta = self.highest_rx_nonce - nonce;
            self.rx_window_bitmap[(delta >> 6) as usize] |= 1u64 << (delta & 63);
        }

        // 5. Erase `prev_rx_key` once the 1,024-packet replay window has completely passed the epoch boundary:
        if self.rx_epoch > 0
            && self.highest_rx_nonce >= (self.rx_epoch * REKEY_INTERVAL) + REPLAY_WINDOW_PACKETS
            && let Some((_, ref mut old_prev)) = self.prev_rx_key
        {
            crate::zeroize_slice(&mut old_prev[..]);
            self.prev_rx_key = None;
        }

        Some(plaintext)
    }
}

fn aead_nonce(nonce: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce.to_le_bytes());
    n
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_1024_packet_replay_window_accepts_large_out_of_order_bursts() {
        let sid = Hash32::from_bytes([0x7a; 32]);
        let mut tx = SessionCipher::new(sid, [0x11; 32], [0x22; 32]);
        let mut rx = SessionCipher::new(sid, [0x22; 32], [0x11; 32]);

        // Seal 800 packets (> 12x wider than legacy 64-packet window) and deliver completely reversed:
        let burst: Vec<(usize, Vec<u8>)> = (0..800usize)
            .map(|i| (i, tx.seal(&i.to_le_bytes())))
            .collect();
        for (idx, pkt) in burst.iter().rev() {
            let plain = rx
                .open(pkt)
                .expect("out-of-order packet within 1024 window");
            assert_eq!(plain, idx.to_le_bytes());
            // Immediate replay is rejected across every 64-bit word of `[u64; 16]`:
            assert!(rx.open(pkt).is_none());
        }

        // Exact boundary check: jump ahead by 1,024 packets (`800 -> 1,824`):
        // Nonce 801 (`delta = 1825 - 801 = 1024`) falls outside window; Nonce 802 (`delta = 1023`) is inside!
        let mut tail = Vec::new();
        for n in 801..=1_825u64 {
            tail.push((n, tx.seal(&n.to_le_bytes())));
        }
        let (_, ref pkt_1825) = tail.last().unwrap().clone();
        assert_eq!(rx.open(pkt_1825).unwrap(), 1_825u64.to_le_bytes());

        let (n_801, ref pkt_801) = tail[0]; // nonce 801, delta = 1024 -> too old!
        let (n_802, ref pkt_802) = tail[1]; // nonce 802, delta = 1023 -> accepted!
        assert_eq!(n_801, 801);
        assert_eq!(n_802, 802);
        assert!(rx.open(pkt_801).is_none());
        assert_eq!(rx.open(pkt_802).unwrap(), 802u64.to_le_bytes());
        assert!(rx.open(pkt_802).is_none());
    }

    #[test]
    fn symmetric_chain_ratchet_rotates_keys_and_decrypts_out_of_order_across_boundary() {
        let sid = Hash32::from_bytes([0x9c; 32]);
        let initial_k = [0x55; 32];
        let mut tx = SessionCipher::new(sid, initial_k, [0x66; 32]);
        let mut rx = SessionCipher::new(sid, [0x66; 32], initial_k);

        // Fast-forward `tx.next_tx_nonce` right before `REKEY_INTERVAL` (`1 << 20`):
        tx.next_tx_nonce = REKEY_INTERVAL - 4;
        // Sync `rx` near the boundary with one authentic epoch-0 packet (`REKEY_INTERVAL - 4`):
        let p_sync = tx.seal(b"epoch0-sync");
        assert_eq!(rx.open(&p_sync).unwrap(), b"epoch0-sync");
        assert_eq!(tx.tx_epoch, 0);
        assert_eq!(rx.rx_epoch, 0);

        // Seal 3 more packets in epoch 0 (`REKEY_INTERVAL - 3 ..= REKEY_INTERVAL - 1`)
        // and 4 packets in epoch 1 (`REKEY_INTERVAL ..= REKEY_INTERVAL + 3`):
        let p_e0_a = tx.seal(b"e0-minus-3");
        let p_e0_b = tx.seal(b"e0-minus-2");
        let p_e0_last = tx.seal(b"e0-last");
        assert_eq!(tx.tx_epoch, 0);
        assert_eq!(tx.tx_key, initial_k);

        let p_e1_first = tx.seal(b"e1-first");
        let p_e1_second = tx.seal(b"e1-second");
        assert_eq!(tx.tx_epoch, 1);
        assert_ne!(tx.tx_key, initial_k);

        // Forged packet claiming huge future epoch (`nonce = u64::MAX`) or bad tag in epoch 1
        // MUST NOT mutate `rx` state:
        let mut forged_far = p_e1_first.clone();
        forged_far[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(rx.open(&forged_far).is_none());
        let mut forged_e1 = p_e1_first.clone();
        forged_e1[10] ^= 0xff;
        assert!(rx.open(&forged_e1).is_none());
        assert_eq!(rx.rx_epoch, 0);
        assert!(rx.prev_rx_key.is_none());

        // Deliver epoch-1 packets BEFORE the delayed epoch-0 packets (no extra RTT!):
        assert_eq!(rx.open(&p_e1_second).unwrap(), b"e1-second");
        assert_eq!(rx.rx_epoch, 1);
        assert!(rx.prev_rx_key.is_some());
        assert_eq!(rx.open(&p_e1_first).unwrap(), b"e1-first");

        // Delayed epoch-0 packets still inside the 1,024-packet window decrypt cleanly via `prev_rx_key`:
        assert_eq!(rx.open(&p_e0_last).unwrap(), b"e0-last");
        assert_eq!(rx.open(&p_e0_a).unwrap(), b"e0-minus-3");
        assert_eq!(rx.open(&p_e0_b).unwrap(), b"e0-minus-2");
        assert!(rx.open(&p_e0_last).is_none());

        // Once `highest_rx_nonce` advances >= `REKEY_INTERVAL + 1,024`, `prev_rx_key` is zeroized & dropped:
        tx.next_tx_nonce = REKEY_INTERVAL + REPLAY_WINDOW_PACKETS;
        let p_past_window = tx.seal(b"window-past-boundary");
        assert_eq!(rx.open(&p_past_window).unwrap(), b"window-past-boundary");
        assert!(rx.prev_rx_key.is_none());
    }
}
