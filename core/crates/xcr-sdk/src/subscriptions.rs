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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! **Pull-Free Recurring Subscriptions & Scoped Allowances** (`XCRSUBS2` ChaCha20-Poly1305 AEAD
//! Store, with read-only migration from legacy `XCRSUBS1`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: `XCRSUBS2` ChaCha20-Poly1305 AEAD sealing (CSPRNG 96-bit nonce,
//!   eliminating `16 H-11` timestamp stream-cipher nonce reuse) and legacy `XCRSUBS1` read-only
//!   decoding delegate directly to `xcr-protocol` (`xcr_crypto::custody_codecs`).
//!
//! Solves recurring SaaS, creator, and utility billing without credit-card pull-authority or
//! smart-contract custody risk:
//! - Users authorize a local `SubscriptionMandate` (`merchant`, `recipient`, `amount_per_cycle`,
//!   `interval_secs`), stored AEAD-encrypted in `<wallet>.subs`.
//! - Merchants have **zero pull access** to the user's `Account` or `Vault`.
//! - Cancelling is an **instant 1-click local state toggle** (`cancel(id)`), immediately stopping
//!   all future cycles without asking the merchant's permission.

use std::io;
use std::path::Path;

use xcr_crypto::custody_codecs::{open_subscriptions_envelope, seal_subscriptions_v3};
use xcr_primitives::Amount;

/// Maximum number of recurring mandates stored in one subscription book (`L-01`).
pub const MAX_SUBSCRIPTION_MANDATES: usize = 256;

/// Upper bound on `<wallet>.subs` file size read from disk (`2 MiB`).
const MAX_SUBS_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Sovereign client-pushed recurring payment mandate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionMandate {
    pub id: u64,
    pub label: String,
    pub recipient: String,
    pub amount: Amount,
    pub interval_secs: u64,
    pub next_due_unix: u64,
    pub completed_cycles: u32,
    pub active: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionBook {
    next_id: u64,
    mandates: Vec<SubscriptionMandate>,
}

impl SubscriptionBook {
    /// Loads `<wallet>.subs` via bounded owner-only I/O, failing closed on authentication or
    /// corruption errors and returning an empty book **only** when the file does not exist.
    pub fn load_checked(path: &Path, master_seed: &[u8; 32]) -> io::Result<Self> {
        let raw =
            match xcr_secrets::owner_only::read_owner_only_file_capped(path, MAX_SUBS_FILE_BYTES) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(Self {
                        next_id: 1,
                        mandates: Vec::new(),
                    });
                }
                Err(e) => return Err(e),
            };
        Self::decrypt_bytes(&raw, master_seed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "subscriptions store at {} failed authentication or is malformed",
                    path.display()
                ),
            )
        })
    }

    /// Fail-closed loader delegating directly to [`Self::load_checked`]: returns an empty book
    /// **only** when the file does not exist and propagates I/O, authentication, or corruption
    /// errors so corruption or duress unlocks never silently reset the book to empty.
    pub fn load(path: &Path, master_seed: &[u8; 32]) -> io::Result<Self> {
        Self::load_checked(path, master_seed)
    }

    /// Seals and writes the subscription book as an owner-only `XCRSUBS2` ChaCha20-Poly1305 AEAD
    /// file using a fresh CSPRNG 96-bit nonce (`16 H-11`).
    pub fn save(&self, path: &Path, master_seed: &[u8; 32]) -> io::Result<()> {
        if self.mandates.len() > MAX_SUBSCRIPTION_MANDATES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "subscription book exceeds maximum of {MAX_SUBSCRIPTION_MANDATES} mandates"
                ),
            ));
        }
        let sealed = self.encrypt_bytes(master_seed);
        xcr_secrets::write_owner_only_file(path, &sealed)
    }

    pub fn add_mandate(
        &mut self,
        label: impl Into<String>,
        recipient: impl Into<String>,
        amount: Amount,
        interval_secs: u64,
        first_due_unix: u64,
    ) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        self.mandates.push(SubscriptionMandate {
            id,
            label: label.into(),
            recipient: recipient.into(),
            amount,
            interval_secs: interval_secs.max(10),
            next_due_unix: first_due_unix,
            completed_cycles: 0,
            active: true,
        });
        id
    }

    /// Instant 1-click sovereign cancellation — merchant cannot charge another cycle.
    pub fn cancel(&mut self, id: u64) -> bool {
        if let Some(m) = self.mandates.iter_mut().find(|m| m.id == id) {
            m.active = false;
            return true;
        }
        false
    }

    /// Returns IDs of active mandates due for execution at `now_unix`.
    pub fn due_mandates(&self, now_unix: u64) -> Vec<SubscriptionMandate> {
        self.mandates
            .iter()
            .filter(|m| m.active && now_unix >= m.next_due_unix && !m.amount.is_zero())
            .cloned()
            .collect()
    }

    /// Advances `next_due_unix` after a cycle payment settles on-chain.
    pub fn mark_cycle_paid(&mut self, id: u64, now_unix: u64) {
        if let Some(m) = self.mandates.iter_mut().find(|m| m.id == id) {
            m.completed_cycles = m.completed_cycles.saturating_add(1);
            let base = m.next_due_unix.max(now_unix);
            m.next_due_unix = base.saturating_add(m.interval_secs);
        }
    }

    pub fn mandates(&self) -> &[SubscriptionMandate] {
        &self.mandates
    }

    fn encode_plain(&self) -> Vec<u8> {
        let mut pt = Vec::new();
        pt.extend_from_slice(&self.next_id.to_le_bytes());
        pt.extend_from_slice(&(self.mandates.len() as u32).to_le_bytes());
        for m in &self.mandates {
            pt.extend_from_slice(&m.id.to_le_bytes());
            pt.extend_from_slice(&m.amount.bits().to_le_bytes());
            pt.extend_from_slice(&m.interval_secs.to_le_bytes());
            pt.extend_from_slice(&m.next_due_unix.to_le_bytes());
            pt.extend_from_slice(&m.completed_cycles.to_le_bytes());
            pt.push(m.active as u8);
            push_str(&mut pt, &m.label);
            push_str(&mut pt, &m.recipient);
        }
        pt
    }

    fn encrypt_bytes(&self, master_seed: &[u8; 32]) -> Vec<u8> {
        let mut pt = self.encode_plain();
        let sealed = seal_subscriptions_v3(master_seed, &pt);
        xcr_secrets::wipe_vec(&mut pt);
        sealed
    }

    fn decrypt_bytes(raw: &[u8], master_seed: &[u8; 32]) -> Option<Self> {
        let mut pt = open_subscriptions_envelope(master_seed, raw)?;
        let parsed = (|| {
            let mut pos = 0usize;
            let next_id = take_u64(&pt, &mut pos)?;
            let count = take_u32(&pt, &mut pos)? as usize;
            // Reject excess mandate counts rather than silently truncating (`L-01`).
            if count > MAX_SUBSCRIPTION_MANDATES {
                return None;
            }
            let mut mandates = Vec::with_capacity(count);
            for _ in 0..count {
                let id = take_u64(&pt, &mut pos)?;
                let amount = Amount::from_bits(take_u128(&pt, &mut pos)?);
                let interval_secs = take_u64(&pt, &mut pos)?;
                let next_due_unix = take_u64(&pt, &mut pos)?;
                let completed_cycles = take_u32(&pt, &mut pos)?;
                let active = *pt.get(pos)? != 0;
                pos += 1;
                let label = take_str(&pt, &mut pos)?;
                let recipient = take_str(&pt, &mut pos)?;
                mandates.push(SubscriptionMandate {
                    id,
                    label,
                    recipient,
                    amount,
                    interval_secs,
                    next_due_unix,
                    completed_cycles,
                    active,
                });
            }
            if pos != pt.len() {
                return None;
            }
            Some(Self { next_id, mandates })
        })();
        xcr_secrets::wipe_vec(&mut pt);
        parsed
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn take_u128(bytes: &[u8], pos: &mut usize) -> Option<u128> {
    let end = pos.checked_add(16)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u128::from_le_bytes(s.try_into().ok()?))
}

fn take_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = take_u32(bytes, pos)? as usize;
    if len > 2048 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    String::from_utf8(s.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::custody_codecs::{
        SUBS_KEY_DOMAIN_V1, SUBS_KS_DOMAIN_V1, SUBS_MAC_DOMAIN_V1, SUBS_MAGIC_V1,
    };
    use xcr_crypto::domain_hash;

    #[test]
    fn subscription_mandates_encrypt_v2_aead_schedule_and_one_click_cancel() {
        let seed = [0x6B; 32];
        let mut book = SubscriptionBook::default();
        let id = book.add_mandate(
            "ProtonMail Plus",
            "proton-merchant",
            Amount::from_chips(999).unwrap(),
            2_592_000,
            1_000,
        );
        assert_eq!(book.due_mandates(999).len(), 0);
        assert_eq!(book.due_mandates(1_000).len(), 1);

        book.mark_cycle_paid(id, 1_005);
        assert_eq!(book.due_mandates(1_010).len(), 0);
        assert_eq!(book.mandates()[0].completed_cycles, 1);

        // Encrypt & decrypt roundtrip under XCRSUBS3 XChaCha20-Poly1305 AEAD with distinct CSPRNG nonces (AUD-04):
        let ct1 = book.encrypt_bytes(&seed);
        let ct2 = book.encrypt_bytes(&seed);
        assert_eq!(&ct1[..8], &xcr_crypto::custody_codecs::SUBS_MAGIC_V3);
        assert_ne!(ct1, ct2, "every save must use a fresh random CSPRNG nonce");
        let mut restored = SubscriptionBook::decrypt_bytes(&ct1, &seed).unwrap();
        assert_eq!(restored.mandates(), book.mandates());

        // Wrong seed or ciphertext tampering fails authentication:
        assert!(SubscriptionBook::decrypt_bytes(&ct1, &[0x6C; 32]).is_none());
        let mut tampered = ct1.clone();
        tampered[22] ^= 0x01;
        assert!(SubscriptionBook::decrypt_bytes(&tampered, &seed).is_none());

        // Instant 1-click cancel stops all future cycles:
        assert!(restored.cancel(id));
        assert!(restored.due_mandates(99_999_999).is_empty());
    }

    #[test]
    fn legacy_xcrsubs1_reads_cleanly_and_excess_mandates_or_corruption_fail_closed() {
        let seed = [0x7Au8; 32];
        let mut book = SubscriptionBook::default();
        book.add_mandate(
            "VPN",
            "vpn-merchant",
            Amount::from_chips(500).unwrap(),
            86_400,
            5_000,
        );
        let pt = book.encode_plain();

        // Synthesize a legacy XCRSUBS1 blob to prove read-only migration compatibility.
        let nb = 1_700_000_000u64.to_le_bytes();
        let key = domain_hash(SUBS_KEY_DOMAIN_V1, &[&seed]).0;
        let mut legacy_ct = vec![0u8; pt.len()];
        for (blk_idx, chunk) in pt.chunks(32).enumerate() {
            let blk = (blk_idx as u64).to_le_bytes();
            let ks = domain_hash(SUBS_KS_DOMAIN_V1, &[&key, &nb, &blk]).0;
            for (i, &b) in chunk.iter().enumerate() {
                legacy_ct[blk_idx * 32 + i] = b ^ ks[i];
            }
        }
        let mac = domain_hash(SUBS_MAC_DOMAIN_V1, &[&key, &SUBS_MAGIC_V1, &nb, &legacy_ct]).0;
        let mut legacy_blob = Vec::new();
        legacy_blob.extend_from_slice(&SUBS_MAGIC_V1);
        legacy_blob.extend_from_slice(&nb);
        legacy_blob.extend_from_slice(&legacy_ct);
        legacy_blob.extend_from_slice(&mac[..16]);

        let migrated = SubscriptionBook::decrypt_bytes(&legacy_blob, &seed).unwrap();
        assert_eq!(migrated.mandates(), book.mandates());

        // Plaintext claiming count > 256 is rejected rather than silently truncated (`L-01`).
        let mut over_count_pt = Vec::new();
        over_count_pt.extend_from_slice(&1u64.to_le_bytes());
        over_count_pt.extend_from_slice(&((MAX_SUBSCRIPTION_MANDATES as u32) + 1).to_le_bytes());
        let sealed_over = seal_subscriptions_v3(&seed, &over_count_pt);
        assert!(SubscriptionBook::decrypt_bytes(&sealed_over, &seed).is_none());

        // `load_checked` fails closed on wrong key / tampered file, returns empty on NotFound.
        let dir = std::env::temp_dir().join(format!("xcr-subs-h11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("wallet.subs");
        assert!(
            SubscriptionBook::load_checked(&path, &seed)
                .unwrap()
                .mandates()
                .is_empty()
        );
        book.save(&path, &seed).unwrap();
        assert_eq!(
            SubscriptionBook::load_checked(&path, &seed)
                .unwrap()
                .mandates(),
            book.mandates()
        );
        assert_eq!(
            SubscriptionBook::load_checked(&path, &[0xFF; 32])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // `load` also fails closed instead of silently returning an empty book on corruption/wrong key.
        assert_eq!(
            SubscriptionBook::load(&path, &seed).unwrap().mandates(),
            book.mandates()
        );
        assert_eq!(
            SubscriptionBook::load(&path, &[0xFF; 32])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
