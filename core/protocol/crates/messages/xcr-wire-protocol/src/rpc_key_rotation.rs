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

//! The records carried by the key rotation messages (`NodeRpcRequest` tags 213-215,
//! `NodeRpcResponse` tag 126, `docs/KEY_ROTATION_PLAN.md`) and the layout of each. The
//! messages themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.
//!
//! Nodes refuse both operations until a signalled upgrade switches key rotation on
//! (`xcr_consensus::KeyRotationRules`).

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_contracts::key_rotation::KeyRecord;
use xcr_contracts::wire::{
    Addr, Amt, Codec, Epoch, ExactBytes, Flag, Hash, Opt, Pubkey, Sampler, Sig, U8, U32,
};
use xcr_crypto::{
    FORS_SIGNATURE_BYTES, ForsFewTimePublicKey, ForsFewTimeSignature, KeyRotationCert, PublicKey,
    RotationAuth, Signature,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

/// A key rotation certificate (`xcr_crypto::KeyRotationCert`) as it travels: exactly one of
/// `outgoing_sig` (signed by the key going out) and `escape` (the escape key's root and its
/// hash-only signature) is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationWire {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub outgoing_sig: Option<Vec<u8>>,
    pub escape: Option<(Hash32, Vec<u8>)>,
    pub new_key_pop_sig: Vec<u8>,
}

impl KeyRotationWire {
    /// The certificate as it travels.
    pub fn from_cert(cert: &KeyRotationCert) -> Self {
        let (outgoing_sig, escape) = match &cert.auth {
            RotationAuth::OutgoingSpendKey(sig) => (Some(sig.to_bytes()), None),
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => (None, Some((escape_pubkey.root, escape_sig.to_bytes()))),
        };
        Self {
            account: cert.account,
            generation: cert.generation,
            previous_pubkey: cert.previous_pubkey,
            new_pubkey: cert.new_pubkey,
            effective_epoch: cert.effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig: cert.new_key_pop_sig.to_bytes(),
        }
    }

    /// The certificate, or `None` if its signatures do not parse or it carries both or
    /// neither kind of authorisation.
    pub fn to_cert(&self) -> Option<KeyRotationCert> {
        let auth = match (&self.outgoing_sig, &self.escape) {
            (Some(sig), None) => RotationAuth::OutgoingSpendKey(Signature::from_bytes(sig)?),
            (None, Some((root, sig))) => RotationAuth::PostLatticeEscape {
                escape_pubkey: ForsFewTimePublicKey { root: *root },
                escape_sig: ForsFewTimeSignature::from_bytes(sig)?,
            },
            _ => return None,
        };
        Some(KeyRotationCert {
            account: self.account,
            generation: self.generation,
            previous_pubkey: self.previous_pubkey,
            new_pubkey: self.new_pubkey,
            effective_epoch: self.effective_epoch,
            auth,
            new_key_pop_sig: Signature::from_bytes(&self.new_key_pop_sig)?,
        })
    }
}

/// Registers the account's hash-only escape key, signed by its active key
/// (`xcr_contracts::key_rotation::escape_root_register_digest_for`). `escape_signed_only` opts the
/// account into accepting only key changes signed by the escape key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeKeyRegistrationWire {
    pub tx_id: Hash32,
    pub account: Address,
    pub pubkey: PublicKey,
    pub escape_root: Hash32,
    pub fee: Amount,
    pub escape_signed_only: bool,
    pub sig: Vec<u8>,
}

/// Replaces the account's escape root, signed by the **current** FORS escape key
/// (`xcr_contracts::key_rotation::escape_root_replace_digest`). Consumes one FORS budget slot
/// under the old root. Ordinary account keys cannot authorize this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeKeyReplacementWire {
    pub tx_id: Hash32,
    pub account: Address,
    pub old_escape_root: Hash32,
    pub new_escape_root: Hash32,
    pub fee: Amount,
    pub escape_sig_slot: u8,
    pub escape_sig: Vec<u8>,
}

/// A key rotation certificate; enforces `outgoing_sig.is_some() != escape.is_some()` on decode.
pub(crate) struct KeyRotation;
impl Codec<KeyRotationWire> for KeyRotation {
    fn put(&self, value: &KeyRotationWire, out: &mut Vec<u8>) {
        Addr.put(&value.account, out);
        U32.put(&value.generation, out);
        Pubkey.put(&value.previous_pubkey, out);
        Pubkey.put(&value.new_pubkey, out);
        Epoch.put(&value.effective_epoch, out);
        Opt(Sig).put(&value.outgoing_sig, out);
        Opt((Hash, ExactBytes(FORS_SIGNATURE_BYTES))).put(&value.escape, out);
        Sig.put(&value.new_key_pop_sig, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<KeyRotationWire> {
        let account = Addr.take(bytes, pos)?;
        let generation = U32.take(bytes, pos)?;
        let previous_pubkey = Pubkey.take(bytes, pos)?;
        let new_pubkey = Pubkey.take(bytes, pos)?;
        let effective_epoch = Epoch.take(bytes, pos)?;
        let outgoing_sig = Opt(Sig).take(bytes, pos)?;
        let escape = Opt((Hash, ExactBytes(FORS_SIGNATURE_BYTES))).take(bytes, pos)?;
        if outgoing_sig.is_some() == escape.is_some() {
            return None;
        }
        let new_key_pop_sig = Sig.take(bytes, pos)?;
        Some(KeyRotationWire {
            account,
            generation,
            previous_pubkey,
            new_pubkey,
            effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig,
        })
    }
    fn len(&self, value: &KeyRotationWire) -> usize {
        Addr.len(&value.account)
            + U32.len(&value.generation)
            + Pubkey.len(&value.previous_pubkey)
            + Pubkey.len(&value.new_pubkey)
            + Epoch.len(&value.effective_epoch)
            + Opt(Sig).len(&value.outgoing_sig)
            + Opt((Hash, ExactBytes(FORS_SIGNATURE_BYTES))).len(&value.escape)
            + Sig.len(&value.new_key_pop_sig)
    }
    fn sample(&self, s: &mut Sampler) -> KeyRotationWire {
        let account = Addr.sample(s);
        let generation = U32.sample(s);
        let previous_pubkey = Pubkey.sample(s);
        let new_pubkey = Pubkey.sample(s);
        let effective_epoch = Epoch.sample(s);
        let (outgoing_sig, escape) = if s.next() & 1 == 0 {
            (Some(Sig.sample(s)), None)
        } else {
            (
                None,
                Some((Hash.sample(s), ExactBytes(FORS_SIGNATURE_BYTES).sample(s))),
            )
        };
        let new_key_pop_sig = Sig.sample(s);
        KeyRotationWire {
            account,
            generation,
            previous_pubkey,
            new_pubkey,
            effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig,
        }
    }
}

struct_codec! {
    /// An escape key registration.
    pub(crate) EscapeRegistration for EscapeKeyRegistrationWire {
        tx_id: Hash, account: Addr, pubkey: Pubkey, escape_root: Hash, fee: Amt,
        escape_signed_only: Flag, sig: Sig,
    }
}

struct_codec! {
    /// An escape key replacement (escape-signed).
    pub(crate) EscapeReplacement for EscapeKeyReplacementWire {
        tx_id: Hash, account: Addr, old_escape_root: Hash, new_escape_root: Hash, fee: Amt,
        escape_sig_slot: U8, escape_sig: ExactBytes(FORS_SIGNATURE_BYTES),
    }
}

struct_codec! {
    /// An account's key record.
    pub(crate) KeyRec for KeyRecord {
        generation: U32, active_pubkey: Pubkey, escape_root: Opt(Hash), escape_signed_only: Flag,
    }
}
