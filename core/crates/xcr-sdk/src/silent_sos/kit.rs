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

//! The owner's kit: the guardians it would alert and the file that holds them.

use super::*;

/// One enrolled guardian, as the owner's kit remembers them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SosGuardian {
    pub label: String,
    /// Where their SOS is sent.
    pub meta: StealthMetaAddress,
    /// Authenticates messages to this guardian.
    pub key: [u8; 32],
    /// The first withdrawal number they can cancel, and how many from there.
    pub first_ticket: u64,
    pub tickets: u16,
    pub enrolled_unix: u64,
}

impl SosGuardian {
    /// `true` if this guardian holds a cancellation for `withdrawal_id`.
    pub fn covers(&self, withdrawal_id: u64) -> bool {
        withdrawal_id >= self.first_ticket
            && withdrawal_id - self.first_ticket < u64::from(self.tickets)
    }
}

/// Everything a wallet opened with the duress PIN needs to raise the alarm.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SosKit {
    pub guardians: Vec<SosGuardian>,
    /// A payment of at least this much, made under the duress PIN, raises the alarm too.
    /// Zero: every payment does.
    pub min_transfer: Amount,
}

pub(super) fn kit_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.SOS.KIT_KEY.V1", &[seed]).0
}

/// A kit file's worth of random bytes: what a wallet with no guardians keeps in its place.
pub fn sos_cover_bytes() -> Vec<u8> {
    let mut out = vec![0u8; SOS_KIT_FILE_LEN];
    os_random_fill(&mut out);
    out
}

impl SosKit {
    /// Adds a guardian. Names and addresses must be new.
    pub fn enrol(&mut self, guardian: SosGuardian) -> Result<(), SosError> {
        check_label(&guardian.label)?;
        if guardian.tickets == 0 || guardian.tickets > MAX_SOS_TICKETS {
            return Err(SosError::BadTicketCount);
        }
        if self.guardians.len() >= MAX_SOS_GUARDIANS {
            return Err(SosError::TooManyGuardians);
        }
        if self
            .guardians
            .iter()
            .any(|g| g.label.eq_ignore_ascii_case(&guardian.label) || g.meta == guardian.meta)
        {
            return Err(SosError::AlreadyEnrolled);
        }
        self.guardians.push(guardian);
        Ok(())
    }

    /// Forgets the guardian called `label`. The cancellations they hold stay valid: see
    /// `docs/GETTING_STARTED.md` ("Silent SOS").
    pub fn remove(&mut self, label: &str) -> Result<SosGuardian, SosError> {
        let pos = self
            .guardians
            .iter()
            .position(|g| g.label.eq_ignore_ascii_case(label.trim()))
            .ok_or(SosError::NotFound)?;
        Ok(self.guardians.remove(pos))
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.guardians.len() * 1_340);
        out.push(KIT_VERSION);
        out.extend_from_slice(&self.min_transfer.bits().to_le_bytes());
        out.push(self.guardians.len() as u8);
        for g in &self.guardians {
            put_str8(&mut out, &g.label);
            out.extend_from_slice(&g.meta.to_bytes());
            out.extend_from_slice(&g.key);
            out.extend_from_slice(&g.first_ticket.to_le_bytes());
            out.extend_from_slice(&g.tickets.to_le_bytes());
            out.extend_from_slice(&g.enrolled_unix.to_le_bytes());
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Option<Self> {
        let mut r = Reader::new(raw);
        if r.u8()? != KIT_VERSION {
            return None;
        }
        let min_transfer = Amount::from_bits(r.u64()?);
        let n = usize::from(r.u8()?);
        if n > MAX_SOS_GUARDIANS {
            return None;
        }
        let guardians = (0..n)
            .map(|_| {
                Some(SosGuardian {
                    label: r.str8()?,
                    meta: StealthMetaAddress::from_bytes(r.take(STEALTH_META_ADDRESS_BYTES)?)?,
                    key: r.arr()?,
                    first_ticket: r.u64()?,
                    tickets: r.u16()?,
                    enrolled_unix: r.u64()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        r.done().then_some(Self {
            guardians,
            min_transfer,
        })
    }

    /// Seals the kit with `seed` (the decoy wallet's) as exactly [`SOS_KIT_FILE_LEN`] bytes,
    /// whatever it holds. `entropy` must be fresh random bytes.
    pub fn seal(&self, seed: &[u8; 32], entropy: [u8; 32]) -> Vec<u8> {
        let plain = self.encode();
        debug_assert!(plain.len() + 4 <= KIT_BODY_LEN);
        // The unused tail is filled from the entropy rather than zeros; it is encrypted either
        // way, this just leaves nothing predictable under the cipher.
        let mut body = Vec::with_capacity(KIT_BODY_LEN);
        body.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        body.extend_from_slice(&plain);
        let mut block = 0u32;
        while body.len() < KIT_BODY_LEN {
            let fill = domain_hash("XCR.SOS.KIT_FILL.V1", &[&entropy, &block.to_le_bytes()]).0;
            let need = (KIT_BODY_LEN - body.len()).min(fill.len());
            body.extend_from_slice(&fill[..need]);
            block += 1;
        }
        let nonce_src = domain_hash("XCR.SOS.KIT_NONCE.V1", &[&entropy]).0;
        let nonce: [u8; 12] = nonce_src[..12].try_into().expect("12 bytes");
        let tag = seal_in_place(&kit_key(seed), &nonce, KIT_AAD, &mut body);
        let mut out = Vec::with_capacity(SOS_KIT_FILE_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        debug_assert_eq!(out.len(), SOS_KIT_FILE_LEN);
        out
    }

    /// Opens a kit file with `seed`. `None` for a wrong-sized file, random cover bytes, another
    /// wallet's kit, or a file that was changed: those failure modes collapse here. Prefer
    /// [`Self::try_open`] when the caller must refuse to treat decode damage as empty.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        Self::try_open(raw, seed).ok()
    }

    /// Opens a kit file with `seed`, distinguishing wrong length, AEAD failure, and a seal that
    /// opened but whose plaintext would not decode.
    pub fn try_open(raw: &[u8], seed: &[u8; 32]) -> Result<Self, KitOpenError> {
        if raw.len() != SOS_KIT_FILE_LEN {
            return Err(KitOpenError::WrongLength);
        }
        let nonce: [u8; 12] = raw[..12]
            .try_into()
            .map_err(|_| KitOpenError::WrongLength)?;
        let tag: [u8; 16] = raw[SOS_KIT_FILE_LEN - 16..]
            .try_into()
            .map_err(|_| KitOpenError::WrongLength)?;
        let mut body = raw[12..SOS_KIT_FILE_LEN - 16].to_vec();
        if !open_in_place(&kit_key(seed), &nonce, KIT_AAD, &mut body, &tag) {
            return Err(KitOpenError::WrongKey);
        }
        let len = u32::from_le_bytes(
            body[..4]
                .try_into()
                .map_err(|_| KitOpenError::Malformed)?,
        ) as usize;
        let Some(plain) = body.get(4..4usize.checked_add(len).ok_or(KitOpenError::Malformed)?)
        else {
            return Err(KitOpenError::Malformed);
        };
        Self::decode(plain).ok_or(KitOpenError::Malformed)
    }
}

/// Why [`SosKit::try_open`] refused a kit file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KitOpenError {
    /// The file is not exactly [`SOS_KIT_FILE_LEN`] bytes.
    WrongLength,
    /// AEAD failed: cover bytes, the wrong seed, or a bit-flipped ciphertext — those three
    /// cannot be told apart.
    WrongKey,
    /// The file opened under this seed but the plaintext would not decode.
    Malformed,
}

#[cfg(test)]
mod edge_try_open {
    use super::*;
    use xcr_crypto::chacha20poly1305::seal_in_place;

    /// AEAD can succeed while the plaintext length/decode is junk → Malformed (not WrongKey).
    #[test]
    fn kit_try_open_malformed_plaintext_after_valid_aead() {
        let seed = [9u8; 32];
        let nonce = [3u8; 12];
        // Claim a body length larger than the ciphertext payload so decode cannot slice it.
        let mut body = vec![0u8; KIT_BODY_LEN];
        body[..4].copy_from_slice(&(KIT_BODY_LEN as u32).to_le_bytes());
        let tag = seal_in_place(&kit_key(&seed), &nonce, KIT_AAD, &mut body);
        let mut raw = Vec::with_capacity(SOS_KIT_FILE_LEN);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&tag);
        assert_eq!(raw.len(), SOS_KIT_FILE_LEN);
        assert_eq!(SosKit::try_open(&raw, &seed), Err(KitOpenError::Malformed));
    }
}
