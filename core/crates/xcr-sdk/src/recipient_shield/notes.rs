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

//! The co-pilot, the people a co-pilot watches over, and the notes the two wallets exchange.

use super::*;

/// The person the owner trusts to watch shielded sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoPilot {
    pub name: String,
    /// The co-pilot's private address (`address/private:…`): where the notes go.
    pub stealth_uri: String,
    pub since_unix: u64,
}

/// Someone this wallet is the co-pilot of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ward {
    pub name: String,
    /// Their public address: what their shielded sends are sent from.
    pub address: Address,
    /// Their private address (`address/private:…`): where a request to undo goes.
    pub stealth_uri: String,
}

/// The token a co-pilot hands back with a request to undo `send_id`: only the owner's wallet
/// can make it, and only someone who read the owner's note has it.
pub fn undo_token(owner_seed: &[u8; 32], send_id: &Hash32) -> [u8; UNDO_TOKEN_BYTES] {
    let mut full = derive_copilot_undo_token(owner_seed, send_id);
    let mut out = [0u8; UNDO_TOKEN_BYTES];
    out.copy_from_slice(&full[..UNDO_TOKEN_BYTES]);
    xcr_secrets::wipe_bytes(&mut full);
    out
}

/// What the owner's wallet tells the co-pilot about one shielded send.
#[derive(Clone, PartialEq, Eq)]
pub struct ShieldedSendNote {
    pub send_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    /// Until when the send can be undone.
    pub cancel_until_unix: u64,
    pub undo_token: [u8; UNDO_TOKEN_BYTES],
}

impl core::fmt::Debug for ShieldedSendNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShieldedSendNote")
            .field("send_id", &self.send_id)
            .field("recipient", &self.recipient)
            .field("amount", &self.amount)
            .field("cancel_until_unix", &self.cancel_until_unix)
            .field("undo_token", &"<redacted>")
            .finish()
    }
}

impl Drop for ShieldedSendNote {
    fn drop(&mut self) {
        xcr_secrets::wipe_bytes(&mut self.undo_token);
    }
}

/// One encrypted memo of the co-pilot protocol. An encrypted memo holds 64 bytes, so a note
/// travels as two: [`Self::NoteSend`] and [`Self::NoteRecipient`].
#[derive(Clone, PartialEq, Eq)]
pub enum CoPilotMemo {
    /// First half of a note: which send, how much, until when.
    NoteSend {
        send_id: Hash32,
        amount: Amount,
        cancel_until_unix: u64,
    },
    /// Second half of a note: who is being paid, and the token for a request to undo.
    /// `send_prefix` is the first four bytes of the send's id.
    NoteRecipient {
        recipient: Address,
        send_prefix: [u8; 4],
        undo_token: [u8; UNDO_TOKEN_BYTES],
    },
    /// The co-pilot asks the owner's wallet to undo `send_id`.
    UndoRequest {
        send_id: Hash32,
        undo_token: [u8; UNDO_TOKEN_BYTES],
    },
}

impl core::fmt::Debug for CoPilotMemo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoteSend {
                send_id,
                amount,
                cancel_until_unix,
            } => f
                .debug_struct("NoteSend")
                .field("send_id", send_id)
                .field("amount", amount)
                .field("cancel_until_unix", cancel_until_unix)
                .finish(),
            Self::NoteRecipient {
                recipient,
                send_prefix,
                undo_token: _,
            } => f
                .debug_struct("NoteRecipient")
                .field("recipient", recipient)
                .field("send_prefix", send_prefix)
                .field("undo_token", &"<redacted>")
                .finish(),
            Self::UndoRequest {
                send_id,
                undo_token: _,
            } => f
                .debug_struct("UndoRequest")
                .field("send_id", send_id)
                .field("undo_token", &"<redacted>")
                .finish(),
        }
    }
}

impl Drop for CoPilotMemo {
    fn drop(&mut self) {
        match self {
            Self::NoteSend { .. } => {}
            Self::NoteRecipient { undo_token, .. } | Self::UndoRequest { undo_token, .. } => {
                xcr_secrets::wipe_bytes(undo_token);
            }
        }
    }
}

pub(super) const MEMO_MARK: char = '~';

impl CoPilotMemo {
    /// The memo's text: at most 64 bytes, so it fits an encrypted memo.
    pub fn to_text(&self) -> String {
        let (kind, raw) = match self {
            Self::NoteSend {
                send_id,
                amount,
                cancel_until_unix,
            } => {
                let mut raw = send_id.as_bytes().to_vec();
                // 80-bit little-endian amount (up to ~1.2e12 XCR at 12 decimals), the widest exact
                // fixed-width integer that keeps the base64url memo within `MAX_STEALTH_MEMO_BYTES`.
                const MAX_NOTE_BITS: u128 = (1u128 << 80) - 1;
                raw.extend_from_slice(&amount.bits().min(MAX_NOTE_BITS).to_le_bytes()[..10]);
                // Seconds since 1970 fit 32 bits until the year 2106; later is clipped to that.
                let until = u32::try_from(*cancel_until_unix).unwrap_or(u32::MAX);
                raw.extend_from_slice(&until.to_le_bytes());
                ('A', raw)
            }
            Self::NoteRecipient {
                recipient,
                send_prefix,
                undo_token,
            } => {
                let mut raw = recipient.as_bytes().to_vec();
                raw.extend_from_slice(send_prefix);
                raw.extend_from_slice(undo_token);
                ('B', raw)
            }
            Self::UndoRequest {
                send_id,
                undo_token,
            } => {
                let mut raw = send_id.as_bytes().to_vec();
                raw.extend_from_slice(undo_token);
                ('U', raw)
            }
        };
        let mut out = String::with_capacity(64);
        out.push(MEMO_MARK);
        out.push(kind);
        out.push_str(&b64url_encode(&raw));
        out
    }

    /// Reads a memo. `None` for anything that isn't exactly one of ours.
    pub fn parse(text: &str) -> Option<Self> {
        let mut chars = text.chars();
        if chars.next()? != MEMO_MARK {
            return None;
        }
        let kind = chars.next()?;
        let body = chars.as_str();
        if body.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        let raw = b64url_decode(body)?;
        match (kind, raw.len()) {
            ('A', 46) => {
                let mut amt_le = [0u8; 16];
                amt_le[..10].copy_from_slice(&raw[32..42]);
                Some(Self::NoteSend {
                    send_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
                    amount: Amount::from_bits(u128::from_le_bytes(amt_le)),
                    cancel_until_unix: u64::from(u32::from_le_bytes(raw[42..46].try_into().ok()?)),
                })
            }
            ('B', 46) => Some(Self::NoteRecipient {
                recipient: Address::from_bytes(raw[..32].try_into().ok()?),
                send_prefix: raw[32..36].try_into().ok()?,
                undo_token: raw[36..46].try_into().ok()?,
            }),
            ('U', 42) => Some(Self::UndoRequest {
                send_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
                undo_token: raw[32..42].try_into().ok()?,
            }),
            _ => None,
        }
    }
}

impl ShieldedSendNote {
    /// The two memos that carry this note.
    pub fn to_memos(&self) -> [CoPilotMemo; 2] {
        let mut send_prefix = [0u8; 4];
        send_prefix.copy_from_slice(&self.send_id.as_bytes()[..4]);
        [
            CoPilotMemo::NoteSend {
                send_id: self.send_id,
                amount: self.amount,
                cancel_until_unix: self.cancel_until_unix,
            },
            CoPilotMemo::NoteRecipient {
                recipient: self.recipient,
                send_prefix,
                undo_token: self.undo_token,
            },
        ]
    }
}

/// A note as the co-pilot's wallet holds it. The recipient and token arrive in the second memo,
/// so they are `None` until it does.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedNote {
    pub send_id: Hash32,
    pub amount: Amount,
    pub cancel_until_unix: u64,
    pub recipient: Option<Address>,
    pub undo_token: Option<[u8; UNDO_TOKEN_BYTES]>,
    pub received_unix: u64,
    /// The person watched over whose pending send on the network matches this note. `None`
    /// until a node confirms it: anyone can send a memo, so an unconfirmed note proves nothing.
    pub ward: Option<Address>,
    /// When this wallet asked the owner to undo it.
    pub undo_requested_unix: Option<u64>,
}

impl core::fmt::Debug for ReceivedNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceivedNote")
            .field("send_id", &self.send_id)
            .field("amount", &self.amount)
            .field("cancel_until_unix", &self.cancel_until_unix)
            .field("recipient", &self.recipient)
            .field("undo_token", &self.undo_token.map(|_| "<redacted>"))
            .field("received_unix", &self.received_unix)
            .field("ward", &self.ward)
            .field("undo_requested_unix", &self.undo_requested_unix)
            .finish()
    }
}

impl Drop for ReceivedNote {
    fn drop(&mut self) {
        if let Some(ref mut token) = self.undo_token {
            xcr_secrets::wipe_bytes(token);
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn recipient_shield_notes_redact_undo_token_in_debug() {
        let token = [0xD5u8; UNDO_TOKEN_BYTES];
        let note = ShieldedSendNote {
            send_id: Hash32::from_bytes([0x11; 32]),
            recipient: Address::from_bytes([0x22; 32]),
            amount: Amount::from_credits(5).unwrap(),
            cancel_until_unix: 1_900_000_000,
            undo_token: token,
        };
        let note_dbg = format!("{note:?}");
        assert!(note_dbg.contains("<redacted>"), "{note_dbg}");
        assert!(!note_dbg.contains("213, 213, 213"), "{note_dbg}");

        let [_, recip_memo] = note.to_memos();
        let recip_dbg = format!("{recip_memo:?}");
        assert!(recip_dbg.contains("<redacted>"), "{recip_dbg}");
        assert!(!recip_dbg.contains("213, 213, 213"), "{recip_dbg}");

        let undo_memo = CoPilotMemo::UndoRequest {
            send_id: note.send_id,
            undo_token: token,
        };
        let undo_dbg = format!("{undo_memo:?}");
        assert!(undo_dbg.contains("<redacted>"), "{undo_dbg}");
        assert!(!undo_dbg.contains("213, 213, 213"), "{undo_dbg}");

        let received = ReceivedNote {
            send_id: note.send_id,
            amount: note.amount,
            cancel_until_unix: note.cancel_until_unix,
            recipient: Some(note.recipient),
            undo_token: Some(token),
            received_unix: 1_899_999_000,
            ward: None,
            undo_requested_unix: None,
        };
        let recv_dbg = format!("{received:?}");
        assert!(recv_dbg.contains("<redacted>"), "{recv_dbg}");
        assert!(!recv_dbg.contains("213, 213, 213"), "{recv_dbg}");
    }
}
