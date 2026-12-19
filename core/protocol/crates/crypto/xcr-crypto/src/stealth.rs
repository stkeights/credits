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

//! Unlinkable post-quantum stealth addresses (V3) with PQ view tags, PQ Carrot (`P-03`) Janus
//! tags, optional outgoing viewing key (OVK) receipts, and unlinkable one-time claims.

use crate::constant_time::ct_eq_slice;
use crate::edwards25519::{EdwardsPoint, Scalar};
use crate::hybrid::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use crate::ml_kem::{ML_KEM_768, PreparedMlKemDecapsKey};
use crate::schnorr25519::{schnorr_sign_hedged, schnorr_verify};
use crate::sha256::{chain_domain_hash, domain_hash};
use crate::signing_keys::{Keypair, PublicKey, Signature, SignatureScheme};
use crate::wots::{wots_one_time_keygen, wots_one_time_sign, wots_one_time_verify};
use crate::wots_merkle::WOTS_CHAINS;
use crate::x25519::{
    is_canonical_high_order_x25519_point, is_low_order_point, x25519, x25519_basepoint,
};
use crate::zeroize::zeroize_bytes;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_csprng::Zeroizing;
use xcr_primitives::{Address, ChainDomain, Hash32};

/// Public stealth address shareable on invoices, profiles and QR codes (`address/private:…`).
///
/// The sender derives each output's shared secret from **both** an X25519 exchange with `scan_pub`
/// and an ML-KEM-768 encapsulation to `scan_kem_ek`, binding every receiver public key to prevent
/// key-substitution (`MAL-BIND-PK`). `spend_schnorr_pk` is the prime-order Edwards25519 half of
/// the recipient's hybrid spend key (used for additive one-time key derivation
/// `ot_schnorr_pk = spend_schnorr_pk + t * B`), and `spend_pub` is the full
/// `HybridKeyBundle::commitment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddress {
    pub scan_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub scan_kem_ek: Vec<u8>,
    /// Prime-order Edwards25519 public key half of the recipient's hybrid spend key (32 bytes).
    pub spend_schnorr_pk: [u8; 32],
    /// Commitment to the hybrid spend key bundle (`HybridKeyBundle::commitment`, 32 bytes).
    pub spend_pub: [u8; 32],
}

/// ML-KEM-768 encapsulation key length inside a [`StealthMetaAddress`].
pub const STEALTH_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext length inside a [`StealthOutput`].
pub const STEALTH_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Encoded meta-address length: `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub` (1,280 B).
pub const STEALTH_META_ADDRESS_BYTES: usize = 32 + STEALTH_KEM_EK_BYTES + 32 + 32;
/// Longest printed private address: `address/private:` + hex(meta) + 8-hex checksum.
pub const STEALTH_URI_MAX_LEN: usize =
    crate::address_text::WORD_PRIVATE.len() + 1 + 2 * STEALTH_META_ADDRESS_BYTES + 8;

/// Exact encoded byte length of a [`StealthClaim::Unlinkable`] (`2,305` bytes).
pub const STEALTH_UNLINKABLE_CLAIM_BYTES: usize = 1 + 32 + 64 + 32 + 32 + WOTS_CHAINS * 32;

impl StealthMetaAddress {
    /// Printed prefix (`address/private:`). Prefer [`Self::to_uri`] / [`Self::from_uri`].
    pub const URI_PREFIX: &'static str = "address/private:";

    /// `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEALTH_META_ADDRESS_BYTES);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&self.scan_kem_ek);
        out.extend_from_slice(&self.spend_schnorr_pk);
        out.extend_from_slice(&self.spend_pub);
        out
    }

    /// Parses `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub`, rejecting low-order X25519
    /// `scan_pub`, invalid ML-KEM keys, and non-prime-order `spend_schnorr_pk`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_META_ADDRESS_BYTES {
            return None;
        }
        let ek_end = 32 + STEALTH_KEM_EK_BYTES;
        let schnorr_end = ek_end + 32;
        let scan_pub: [u8; 32] = bytes[..32].try_into().ok()?;
        let scan_kem_ek = bytes[32..ek_end].to_vec();
        let spend_schnorr_pk: [u8; 32] = bytes[ek_end..schnorr_end].try_into().ok()?;
        let spend_pub: [u8; 32] = bytes[schnorr_end..].try_into().ok()?;
        if is_low_order_point(&scan_pub)
            || !ML_KEM_768.check_encapsulation_key(&scan_kem_ek)
            || !EdwardsPoint::from_bytes(&spend_schnorr_pk).is_some_and(|p| p.is_prime_order())
        {
            return None;
        }
        Some(Self {
            scan_pub,
            scan_kem_ek,
            spend_schnorr_pk,
            spend_pub,
        })
    }

    /// Formats this meta-address as a shareable `address/private:…` text string.
    pub fn to_uri(&self) -> String {
        crate::address_text::format_private_address(&self.to_bytes())
    }

    /// Parses a shareable `address/private:…` text string (checksum required).
    pub fn from_uri(uri: &str) -> Option<Self> {
        let bytes =
            crate::address_text::parse_address_text(crate::address_text::WORD_PRIVATE, uri)?;
        Self::from_bytes(&bytes)
    }

    /// Prefix of a short code: the 32-byte id of a published meta-address, small enough for an
    /// instantly scannable QR code.
    pub const SHORT_CODE_PREFIX: &'static str = "xcrsid1_";

    /// Content address of this meta-address. Nodes store published addresses under it, and a
    /// payer checks that whatever a node returns hashes to it, so a node can't substitute its own.
    pub fn id(&self) -> Hash32 {
        stealth_address_id(&self.to_bytes())
    }

    /// `xcrsid1_<64-hex id>`: a short stand-in for this address once it has been published.
    pub fn short_code(&self) -> String {
        format!("{}{}", Self::SHORT_CODE_PREFIX, self.id().to_hex())
    }
}

/// The id of an encoded meta-address (`StealthMetaAddress::to_bytes`): its short-code content address.
pub fn stealth_address_id(meta_bytes: &[u8]) -> Hash32 {
    domain_hash("XCR.STEALTH.ADDRESS_ID.V1", &[meta_bytes])
}

/// Parses an `xcrsid1_<64-hex>` short code into the id it names.
pub fn parse_stealth_short_code(code: &str) -> Option<Hash32> {
    let hex = code
        .trim()
        .strip_prefix(StealthMetaAddress::SHORT_CODE_PREFIX)?;
    (hex.len() == 64).then(|| xcr_primitives::decode_hex_array::<32>(hex).map(Hash32))?
}

/// Maximum OVK receipt ciphertext length accepted by [`StealthOutput::from_bytes`].
pub const MAX_STEALTH_OUT_CIPHERTEXT_BYTES: usize = 1_024;

/// Version tag prefix for canonical V3 [`StealthOutput`] encoding.
const STEALTH_OUTPUT_VERSION: u8 = 3;

/// Fixed-size prefix + suffix byte length of an encoded V3 [`StealthOutput`] (excluding
/// `out_ciphertext`): `version (1) || ephemeral_pub (32) || kem_ciphertext (1,088) ||
/// view_tag (1) || janus_tag (16) || out_ct_len (2) || one_time_address (32) = 1,172`.
pub const STEALTH_OUTPUT_MIN_BYTES: usize = 1 + 32 + STEALTH_KEM_CT_BYTES + 1 + 16 + 2 + 32;

/// On-chain stealth output header (V3): ephemeral X25519 key, ML-KEM-768 ciphertext, 1-byte
/// post-quantum view tag, 16-byte PQ Carrot (`P-03`) Janus tag, optional OVK receipt ciphertext,
/// and the unlinkable one-time address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutput {
    pub ephemeral_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 1-byte post-quantum view tag derived from the **combined** X25519 + ML-KEM-768 shared
    /// secret ([`compute_view_tag_v2`]).
    ///
    /// Scan-speed trade-off: scanners must decapsulate ML-KEM-768 before checking this tag
    /// (avoiding a quantum oracle where breaking X25519 alone reveals 1-byte matches), while still
    /// early-rejecting ~255/256 non-matching outputs before Edwards point derivation and WOTS+
    /// key generation.
    pub view_tag: u8,
    /// 16-byte PQ Carrot (`P-03`) Janus-attack authentication tag over
    /// `(ephemeral_pub, kem_ciphertext, ot_schnorr_pk, pq_wots_root)`.
    pub janus_tag: [u8; 16],
    /// Optional sender outgoing-viewing-key (OVK) encrypted receipt ciphertext (`P-03` PQ Carrot).
    pub out_ciphertext: Vec<u8>,
    pub one_time_address: Address,
}

impl StealthOutput {
    /// Canonical V3 encoding:
    /// `version (1) || ephemeral_pub (32) || kem_ciphertext (1,088) || view_tag (1) ||
    ///  janus_tag (16) || out_ct_len (2 LE) || out_ciphertext || one_time_address (32)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        assert_eq!(
            self.kem_ciphertext.len(),
            STEALTH_KEM_CT_BYTES,
            "StealthOutput kem_ciphertext must be {STEALTH_KEM_CT_BYTES} bytes"
        );
        assert!(
            self.out_ciphertext.len() <= MAX_STEALTH_OUT_CIPHERTEXT_BYTES,
            "StealthOutput out_ciphertext exceeds {MAX_STEALTH_OUT_CIPHERTEXT_BYTES} bytes"
        );
        let mut out = Vec::with_capacity(STEALTH_OUTPUT_MIN_BYTES + self.out_ciphertext.len());
        out.push(STEALTH_OUTPUT_VERSION);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_ciphertext);
        out.push(self.view_tag);
        out.extend_from_slice(&self.janus_tag);
        out.extend_from_slice(&(self.out_ciphertext.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.out_ciphertext);
        out.extend_from_slice(self.one_time_address.as_bytes());
        out
    }

    /// Parses a canonical V3 [`StealthOutput`] produced by [`Self::to_bytes`], rejecting wrong
    /// versions, truncated/trailing bytes, oversized `out_ciphertext`, and low-order
    /// `ephemeral_pub`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < STEALTH_OUTPUT_MIN_BYTES || bytes[0] != STEALTH_OUTPUT_VERSION {
            return None;
        }
        let ephemeral_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
        if is_low_order_point(&ephemeral_pub) {
            return None;
        }
        let ct_end = 33 + STEALTH_KEM_CT_BYTES;
        let kem_ciphertext = bytes[33..ct_end].to_vec();
        let view_tag = bytes[ct_end];
        let janus_end = ct_end + 1 + 16;
        let janus_tag: [u8; 16] = bytes[ct_end + 1..janus_end].try_into().ok()?;
        let out_len = u16::from_le_bytes(bytes[janus_end..janus_end + 2].try_into().ok()?) as usize;
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return None;
        }
        let out_start = janus_end + 2;
        let out_end = out_start.checked_add(out_len)?;
        if bytes.len() != out_end.checked_add(32)? {
            return None;
        }
        let out_ciphertext = bytes[out_start..out_end].to_vec();
        let one_time_address = Address(bytes[out_end..out_end + 32].try_into().ok()?);
        Some(Self {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address,
        })
    }
}

/// Authorisation mode for a V3 [`StealthClaim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StealthClaimMode {
    /// Unlinkable one-time Schnorr + one-time WOTS+ claim (never publishes `spend_pub`).
    Unlinkable = 1,
    /// Explicit hybrid spend-key claim (links `spend_pub` on-chain; documented trade-off).
    PqHybridWithSpendKey = 2,
}

/// On-chain claim witness sweeping a V3 [`StealthOutput`] to a claimant account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StealthClaim {
    /// **Default — unlinkable claim:** publishes only the one-time `ot_schnorr_pk` and one-time
    /// `pq_wots_root` (zero static `spend_pub` ever published).
    ///
    /// Security properties:
    /// - **Passive observer (classical or quantum):** 100% unlinkable across claims.
    /// - **Third-party active quantum attacker:** cannot forge `pq_wots_chains` because the WOTS+
    ///   seed is derived from the ML-KEM-768-protected shared secret `ss`.
    /// - **Classical sender:** knows `ss` (and thus WOTS+), but cannot forge `ot_schnorr_sig`
    ///   without `spend_schnorr_sk` (no clawback).
    /// - **CRQC sender:** a sender who also owns a CRQC already knows `ss` and could solve the
    ///   classical discrete log on `ot_schnorr_pk`; for sender-CRQC PQ unlinkability, use the
    ///   shielded STARK pool (`xcr-stark-circuits`).
    Unlinkable {
        ot_schnorr_pk: [u8; 32],
        ot_schnorr_sig: [u8; 64],
        pq_wots_pub_seed: [u8; 32],
        pq_wots_root: [u8; 32],
        pq_wots_chains: Box<[[u8; 32]; WOTS_CHAINS]>,
    },
    /// Explicit hybrid (Schnorr + ML-DSA-65) spend-key proof.
    ///
    /// **Privacy warning:** publishing `spend_pub` links every claim made under this mode to the
    /// same recipient. Prefer [`Self::Unlinkable`] or the shielded STARK pool.
    PqHybridWithSpendKey {
        spend_pub: [u8; 32],
        tweak_scalar: [u8; 32],
        pq_wots_root: [u8; 32],
        hybrid_signature: Vec<u8>,
    },
}

impl StealthClaim {
    #[inline]
    pub const fn mode(&self) -> StealthClaimMode {
        match self {
            Self::Unlinkable { .. } => StealthClaimMode::Unlinkable,
            Self::PqHybridWithSpendKey { .. } => StealthClaimMode::PqHybridWithSpendKey,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Unlinkable {
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains,
            } => {
                let mut out = Vec::with_capacity(STEALTH_UNLINKABLE_CLAIM_BYTES);
                out.push(StealthClaimMode::Unlinkable as u8);
                out.extend_from_slice(ot_schnorr_pk);
                out.extend_from_slice(ot_schnorr_sig);
                out.extend_from_slice(pq_wots_pub_seed);
                out.extend_from_slice(pq_wots_root);
                for c in pq_wots_chains.iter() {
                    out.extend_from_slice(c);
                }
                out
            }
            Self::PqHybridWithSpendKey {
                spend_pub,
                tweak_scalar,
                pq_wots_root,
                hybrid_signature,
            } => {
                let mut out = Vec::with_capacity(1 + 32 + 32 + 32 + hybrid_signature.len());
                out.push(StealthClaimMode::PqHybridWithSpendKey as u8);
                out.extend_from_slice(spend_pub);
                out.extend_from_slice(tweak_scalar);
                out.extend_from_slice(pq_wots_root);
                out.extend_from_slice(hybrid_signature);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        if tag == StealthClaimMode::Unlinkable as u8 {
            if bytes.len() != STEALTH_UNLINKABLE_CLAIM_BYTES {
                return None;
            }
            let ot_schnorr_pk: [u8; 32] = bytes[1..33].try_into().ok()?;
            let ot_schnorr_sig: [u8; 64] = bytes[33..97].try_into().ok()?;
            let pq_wots_pub_seed: [u8; 32] = bytes[97..129].try_into().ok()?;
            let pq_wots_root: [u8; 32] = bytes[129..161].try_into().ok()?;
            let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            let mut pos = 161;
            for slot in chains.iter_mut() {
                slot.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
            }
            return Some(Self::Unlinkable {
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains: chains,
            });
        }
        if tag == StealthClaimMode::PqHybridWithSpendKey as u8 {
            if bytes.len() < 1 + 96 || bytes.len() > 1 + 96 + HYBRID_SIGNATURE_WITH_KEY_BYTES {
                return None;
            }
            return Some(Self::PqHybridWithSpendKey {
                spend_pub: bytes[1..33].try_into().ok()?,
                tweak_scalar: bytes[33..65].try_into().ok()?,
                pq_wots_root: bytes[65..97].try_into().ok()?,
                hybrid_signature: bytes[97..].to_vec(),
            });
        }
        None
    }
}

/// Recipient's private stealth keys: X25519 + ML-KEM-768 scanning keys and a hybrid spend key.
pub struct StealthKeypair {
    scan_secret: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_kp: Keypair,
    meta: StealthMetaAddress,
}

impl Clone for StealthKeypair {
    fn clone(&self) -> Self {
        Self {
            scan_secret: self.scan_secret,
            prepared_kem_dk: self.prepared_kem_dk.clone(),
            spend_seed: self.spend_seed,
            spend_kp: self
                .spend_kp
                .try_clone()
                .expect("stealth spend keys are hybrid/stateless"),
            meta: self.meta.clone(),
        }
    }
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
    }
}

/// Combines both shared secrets with the full transcript and all receiver public keys
/// (fixing `MAL-BIND-PK`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_stealth_shared_secret(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    scan_pub: &[u8; 32],
    scan_kem_ek: &[u8],
    spend_schnorr_pk: &[u8; 32],
    spend_pub: &[u8; 32],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.SHARED.V3",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            scan_pub,
            scan_kem_ek,
            spend_schnorr_pk,
            spend_pub,
        ],
    )
}

#[inline]
fn stealth_tweak_scalar(ss: &[u8; 32]) -> Scalar {
    Scalar::hash_from_parts("XCR.STEALTH.TWEAK.V3", &[ss])
}

#[inline]
fn stealth_pq_wots_params(ss: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let seed = domain_hash("XCR.STEALTH.PQ_WOTS_SEED.V3", &[ss]).0;
    let pub_seed = domain_hash("XCR.STEALTH.PQ_WOTS_PUB.V3", &[ss]).0;
    let root = wots_one_time_keygen(&seed, &pub_seed);
    (seed, pub_seed, root)
}

#[inline]
fn stealth_memo_key_v3(ss: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.STEALTH.MEMO_KEY.V3", &[ss]).0
}

#[inline]
fn stealth_janus_tag(
    ss: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    ot_schnorr_pk: &[u8; 32],
    pq_wots_root: &[u8; 32],
) -> [u8; 16] {
    let full = domain_hash(
        "XCR.STEALTH.JANUS.V3",
        &[
            ss,
            ephemeral_pub,
            kem_ciphertext,
            ot_schnorr_pk,
            pq_wots_root,
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

pub(crate) fn one_time_address(ot_schnorr_pk: &[u8; 32], pq_wots_root: &[u8; 32]) -> Address {
    Address(domain_hash("XCR.STEALTH.OT_ADDR.V3", &[ot_schnorr_pk, pq_wots_root]).0)
}

pub(crate) fn claim_message(
    chain: &ChainDomain,
    one_time_address: &Address,
    claimant_account: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.STEALTH.CLAIM_MSG.V3",
        chain,
        &[one_time_address.as_bytes(), claimant_account.as_bytes()],
    )
}

#[inline]
fn pq_claim_message(claim_msg: &Hash32, ot_schnorr_sig: &[u8; 64]) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.PQ_CLAIM_MSG.V3",
        &[claim_msg.as_bytes(), ot_schnorr_sig],
    )
}

/// The scanning secrets a stealth seed derives: the X25519 scan secret and the ML-KEM-768 key
/// generation seeds `(d, z)`.
fn scan_key_material(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        domain_hash("XCR.STEALTH.SCAN_SK.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_D.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_Z.V1", &[seed]).0,
    )
}

/// The `(spend_schnorr_pk, spend_pub)` derived from a stealth seed.
fn spend_pubs_for_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
    let schnorr_pk = *kp
        .hybrid_key_bundle()
        .expect("stealth spend keys are hybrid")
        .schnorr_public_key();
    let spend_pub = kp.public_key().merkle_root.0;
    zeroize_bytes(&mut spend_seed);
    (schnorr_pk, spend_pub)
}

/// Scans one announced V3 output with the scanning keys: recomputes both X25519 and ML-KEM-768
/// shared secrets, filters on the PQ view tag, checks the PQ Carrot Janus tag and one-time
/// address, and returns `(shared_secret, memo_key)` on a match.
fn open_output(
    scan_secret: &[u8; 32],
    prepared_kem_dk: &PreparedMlKemDecapsKey,
    meta: &StealthMetaAddress,
    output: &StealthOutput,
) -> Option<([u8; 32], [u8; 32])> {
    let mut shared = x25519(scan_secret, &output.ephemeral_pub);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let Ok(mut kem_shared) =
        ML_KEM_768.decapsulate_prepared(prepared_kem_dk, &output.kem_ciphertext)
    else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let mut ss = derive_stealth_shared_secret(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        &meta.scan_pub,
        &meta.scan_kem_ek,
        &meta.spend_schnorr_pk,
        &meta.spend_pub,
    )
    .0;
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    if !matches_view_tag_v2(output.view_tag, &ss) {
        zeroize_bytes(&mut ss);
        return None;
    }
    let Some(spend_pt) = EdwardsPoint::from_bytes(&meta.spend_schnorr_pk) else {
        zeroize_bytes(&mut ss);
        return None;
    };
    let mut tweak = stealth_tweak_scalar(&ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(&ss);
    zeroize_bytes(&mut pq_seed);
    let expected_janus = stealth_janus_tag(
        &ss,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        &ot_schnorr_pk,
        &pq_wots_root,
    );
    if !ct_eq_slice(&expected_janus, &output.janus_tag)
        || one_time_address(&ot_schnorr_pk, &pq_wots_root) != output.one_time_address
    {
        zeroize_bytes(&mut ss);
        return None;
    }
    let memo_key = stealth_memo_key_v3(&ss);
    Some((ss, memo_key))
}

/// Encoded [`StealthViewKey`] length:
/// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub` (160 bytes).
pub const STEALTH_VIEW_KEY_BYTES: usize = 160;

/// **Watch-only stealth keys**: the scanning half of a [`StealthKeypair`], without the spend key.
///
/// A device holding it finds the payments sent to the stealth address, reads their memos and
/// learns each output's claim witness (`stealth_tweak`), but can't claim anything: a claim needs a hybrid
/// signature by the spend key ([`StealthKeypair::sign_claim`]), which stays on the device that
/// holds the seed. It does reveal which payments are yours, so it is private, not public.
#[derive(Clone)]
pub struct StealthViewKey {
    scan_secret: [u8; 32],
    kem_d: [u8; 32],
    kem_z: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    meta: StealthMetaAddress,
}

impl Drop for StealthViewKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.kem_d);
        zeroize_bytes(&mut self.kem_z);
    }
}

impl StealthViewKey {
    /// The view key of the [`StealthKeypair`] with the same `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, kem_d, kem_z) = scan_key_material(seed);
        let (spend_schnorr_pk, spend_pub) = spend_pubs_for_seed(seed);
        Self::from_parts(scan_secret, kem_d, kem_z, spend_schnorr_pk, spend_pub)
    }

    fn from_parts(
        scan_secret: [u8; 32],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
        spend_schnorr_pk: [u8; 32],
        spend_pub: [u8; 32],
    ) -> Self {
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        drop(scan_kem_dk);
        Self {
            meta: StealthMetaAddress {
                scan_pub: x25519_basepoint(&scan_secret),
                scan_kem_ek,
                spend_schnorr_pk,
                spend_pub,
            },
            scan_secret,
            kem_d,
            kem_z,
            prepared_kem_dk,
        }
    }

    /// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub`. Secret: whoever holds it sees
    /// your payments.
    pub fn to_bytes(&self) -> [u8; STEALTH_VIEW_KEY_BYTES] {
        let mut out = [0u8; STEALTH_VIEW_KEY_BYTES];
        out[..32].copy_from_slice(&self.scan_secret);
        out[32..64].copy_from_slice(&self.kem_d);
        out[64..96].copy_from_slice(&self.kem_z);
        out[96..128].copy_from_slice(&self.meta.spend_schnorr_pk);
        out[128..].copy_from_slice(&self.meta.spend_pub);
        out
    }

    /// Exports `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub` inside a
    /// [`Zeroizing`] guard that wipes the buffer on drop.
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; STEALTH_VIEW_KEY_BYTES]> {
        Zeroizing::new(self.to_bytes())
    }

    /// Parses [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_VIEW_KEY_BYTES {
            return None;
        }
        let part = |i: usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            out
        };
        let spend_schnorr_pk = part(3);
        if !EdwardsPoint::from_bytes(&spend_schnorr_pk).is_some_and(|p| p.is_prime_order()) {
            return None;
        }
        Some(Self::from_parts(
            part(0),
            part(1),
            part(2),
            spend_schnorr_pk,
            part(4),
        ))
    }

    /// The stealth address these keys scan for.
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// Commitment to the spend key that claims what these keys find.
    pub fn spend_pub(&self) -> [u8; 32] {
        self.meta.spend_pub
    }

    /// [`StealthKeypair::scan_and_open_with_memo_key`] with the view key alone.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(&self.scan_secret, &self.prepared_kem_dk, &self.meta, output)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`] returning the `shared_secret`
    /// witness for each matching output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        #[cfg(not(feature = "std"))]
        {
            outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                .collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs
                    .iter()
                    .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                    .collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || {
                            c.iter()
                                .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }
}

impl StealthKeypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, mut kem_d, mut kem_z) = scan_key_material(seed);
        let scan_pub = x25519_basepoint(&scan_secret);
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        crate::zeroize_bytes(&mut kem_d);
        crate::zeroize_bytes(&mut kem_z);
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        drop(scan_kem_dk);
        let spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
        let spend_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
        let spend_schnorr_pk = *spend_kp
            .hybrid_key_bundle()
            .expect("stealth spend keys are hybrid")
            .schnorr_public_key();
        let spend_pub = spend_kp.public_key().merkle_root.0;
        Self {
            scan_secret,
            prepared_kem_dk,
            spend_seed,
            spend_kp,
            meta: StealthMetaAddress {
                scan_pub,
                scan_kem_ek,
                spend_schnorr_pk,
                spend_pub,
            },
        }
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// [`Self::scan_and_open`] for many outputs at once, spread across the machine's cores.
    /// Uses [`PreparedMlKemDecapsKey`] so `H(ek)`, `byte_decode`, and `Shake128` matrix `Â`
    /// sampling are precomputed once instead of repeated per output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        #[cfg(not(feature = "std"))]
        {
            outputs.iter().map(|o| self.scan_and_open(o)).collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs.iter().map(|o| self.scan_and_open(o)).collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || c.iter().map(|o| self.scan_and_open(o)).collect::<Vec<_>>())
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }

    /// Scans an announced output and returns `(shared_secret, memo_key)` on a match, where
    /// `memo_key` is cryptographically separated from the claim witness so on-chain claims never
    /// expose encrypted memos.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(&self.scan_secret, &self.prepared_kem_dk, &self.meta, output)
    }

    /// Scans an announced output: recomputes the shared secret from both the X25519 exchange
    /// and ML-KEM decapsulation, filters on the view tag, checks the one-time address, and
    /// returns the `stealth_tweak` witness on a match.
    pub fn scan_and_open(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        self.scan_and_open_with_memo_key(output)
            .map(|(stealth_tweak, _)| stealth_tweak)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`].
    pub fn scan_and_open_many_with_memo_key(
        &self,
        outputs: &[StealthOutput],
    ) -> Vec<Option<([u8; 32], [u8; 32])>> {
        #[cfg(not(feature = "std"))]
        {
            outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o))
                .collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs
                    .iter()
                    .map(|o| self.scan_and_open_with_memo_key(o))
                    .collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || {
                            c.iter()
                                .map(|o| self.scan_and_open_with_memo_key(o))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }

    /// Scans an output and returns its one-time spending seed on a match.
    pub fn scan_output(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        let mut stealth_tweak = self.scan_and_open(output)?;
        let ot_seed = domain_hash(
            "XCR.STEALTH.OT_SPEND_SEED.V2",
            &[&self.spend_seed, &stealth_tweak],
        )
        .0;
        zeroize_bytes(&mut stealth_tweak);
        Some(ot_seed)
    }

    /// Signs an **unlinkable** V3 claim ([`StealthClaim::Unlinkable`]) sweeping `one_time_address`
    /// into `claimant_account` without ever revealing `spend_pub`.
    pub fn sign_claim(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_account: &Address,
        shared_secret: &[u8; 32],
    ) -> StealthClaim {
        let mut tweak = stealth_tweak_scalar(shared_secret);
        let mut spend_sk = *self
            .spend_kp
            .hybrid_schnorr_secret()
            .expect("stealth spend keys are hybrid");
        let mut ot_sk = spend_sk + tweak;
        zeroize_bytes(&mut spend_sk.0);
        zeroize_bytes(&mut tweak.0);
        let ot_schnorr_pk = EdwardsPoint::mul_basepoint_ct(&ot_sk).to_bytes();
        let msg = claim_message(chain, one_time_address, claimant_account);
        let mut aux = crate::os_random_32();
        let ot_schnorr_sig = schnorr_sign_hedged(&ot_sk, &ot_schnorr_pk, msg.as_bytes(), &aux);
        zeroize_bytes(&mut aux);
        zeroize_bytes(&mut ot_sk.0);

        let (mut pq_seed, pq_wots_pub_seed, pq_wots_root) = stealth_pq_wots_params(shared_secret);
        let pq_msg = pq_claim_message(&msg, &ot_schnorr_sig);
        let pq_wots_chains = wots_one_time_sign(
            &pq_seed,
            &pq_wots_pub_seed,
            &pq_wots_root,
            pq_msg.as_bytes(),
        );
        zeroize_bytes(&mut pq_seed);

        StealthClaim::Unlinkable {
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
        }
    }

    /// Signs a claim using the static hybrid spend key ([`StealthClaim::PqHybridWithSpendKey`]).
    ///
    /// **Privacy warning:** this reveals `spend_pub` on-chain and links claims. Prefer
    /// [`Self::sign_claim`] or the shielded STARK pool.
    pub fn sign_claim_with_spend_key(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_account: &Address,
        shared_secret: &[u8; 32],
    ) -> StealthClaim {
        let mut tweak = stealth_tweak_scalar(shared_secret);
        let tweak_scalar = tweak.0;
        zeroize_bytes(&mut tweak.0);
        let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(shared_secret);
        zeroize_bytes(&mut pq_seed);
        let msg = claim_message(chain, one_time_address, claimant_account);
        let hybrid_signature = self
            .spend_kp
            .sign_hybrid_publishing(msg.as_bytes())
            .expect("stealth spend keys are hybrid")
            .to_bytes();
        StealthClaim::PqHybridWithSpendKey {
            spend_pub: self.meta.spend_pub,
            tweak_scalar,
            pq_wots_root,
            hybrid_signature,
        }
    }
}

/// Verifies a V3 [`StealthClaim`] sweeping `one_time_address` into `claimant_account`.
pub fn verify_stealth_claim(
    chain: &ChainDomain,
    ot_address: &Address,
    claimant_account: &Address,
    claim: &StealthClaim,
) -> bool {
    let msg = claim_message(chain, ot_address, claimant_account);
    match claim {
        StealthClaim::Unlinkable {
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
        } => {
            if one_time_address_for(ot_schnorr_pk, pq_wots_root) != *ot_address {
                return false;
            }
            if !schnorr_verify(ot_schnorr_pk, msg.as_bytes(), ot_schnorr_sig) {
                return false;
            }
            let pq_msg = pq_claim_message(&msg, ot_schnorr_sig);
            wots_one_time_verify(
                pq_wots_root,
                pq_wots_pub_seed,
                pq_msg.as_bytes(),
                pq_wots_chains,
            )
        }
        StealthClaim::PqHybridWithSpendKey {
            spend_pub,
            tweak_scalar,
            pq_wots_root,
            hybrid_signature,
        } => {
            if hybrid_signature.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES {
                return false;
            }
            let Some(tweak) = Scalar::from_canonical_bytes(tweak_scalar) else {
                return false;
            };
            let Some(sig) = Signature::from_bytes(hybrid_signature) else {
                return false;
            };
            let Some(bundle) = sig.hybrid_key_bundle() else {
                return false;
            };
            if !ct_eq_slice(bundle.commitment().as_bytes(), spend_pub) {
                return false;
            }
            let Some(spend_pt) = EdwardsPoint::from_bytes(bundle.schnorr_public_key()) else {
                return false;
            };
            let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
            if ot_pt == EdwardsPoint::identity()
                || one_time_address_for(&ot_pt.to_bytes(), pq_wots_root) != *ot_address
            {
                return false;
            }
            let spend_key = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32(*spend_pub),
            };
            spend_key.verify(msg.as_bytes(), &sig)
        }
    }
}

/// The V3 one-time address for `(ot_schnorr_pk, pq_wots_root)`.
pub fn one_time_address_for(ot_schnorr_pk: &[u8; 32], pq_wots_root: &[u8; 32]) -> Address {
    one_time_address(ot_schnorr_pk, pq_wots_root)
}

/// Validates that `ephemeral_pub` is a canonical (`< 2^255 - 19`), non-low-order Curve25519
/// u-coordinate and `kem_ciphertext` has exact `ML-KEM-768` ciphertext length (`NODE-03`).
pub fn is_valid_stealth_announcement(ephemeral_pub: &[u8; 32], kem_ciphertext: &[u8]) -> bool {
    kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
        && is_canonical_high_order_x25519_point(ephemeral_pub)
}

/// Derives the Stealth V3 one-time address from `spend_schnorr_pk` and `shared_secret`
/// (matching [`StealthKeypair::scan_and_open`] and [`derive_stealth_output`]).
///
/// Returns `None` if `spend_schnorr_pk` is not a prime-order Edwards25519 point or if the
/// tweaked one-time point degenerates to the identity.
pub fn stealth_v3_one_time_address(
    spend_schnorr_pk: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Option<Address> {
    let spend_pt = EdwardsPoint::from_bytes(spend_schnorr_pk)?;
    if !spend_pt.is_prime_order() {
        return None;
    }
    let mut tweak = stealth_tweak_scalar(shared_secret);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(shared_secret);
    zeroize_bytes(&mut pq_seed);
    Some(one_time_address(&ot_schnorr_pk, &pq_wots_root))
}

/// Computes the legacy 1-byte recipient scan tag from `shared_secret_prefix` (for example an
/// X25519 ECDH shared secret). Prefer [`compute_view_tag_v2`] for post-quantum stealth V3.
#[inline]
pub fn compute_view_tag(shared_secret_prefix: &[u8]) -> u8 {
    domain_hash("XCR.STEALTH.SCAN_TAG.V1", &[shared_secret_prefix]).as_bytes()[0]
}

/// Returns `true` when `tag` matches [`compute_view_tag`] for `shared_secret_prefix`.
#[inline]
pub fn matches_view_tag(tag: u8, shared_secret_prefix: &[u8]) -> bool {
    compute_view_tag(shared_secret_prefix) == tag
}

/// Computes the 1-byte **post-quantum** view tag from the combined X25519 + ML-KEM-768 shared
/// secret `ss`. Prevents a quantum attacker who breaks X25519 from using the view tag as an
/// output-matching oracle.
#[inline]
pub fn compute_view_tag_v2(shared_secret: &[u8; 32]) -> u8 {
    domain_hash("XCR.STEALTH.SCAN_TAG.V2", &[shared_secret]).as_bytes()[0]
}

/// Returns `true` when `tag` matches [`compute_view_tag_v2`] for `shared_secret`.
#[inline]
pub fn matches_view_tag_v2(tag: u8, shared_secret: &[u8; 32]) -> bool {
    compute_view_tag_v2(shared_secret) == tag
}

/// Seals a sender outgoing-viewing-key (OVK) receipt (`P-03` PQ Carrot) under `ovk`, bound to
/// `(one_time_address, ephemeral_pub)`.
pub fn seal_outgoing_receipt(
    ovk: &[u8; 32],
    ot_address: &Address,
    ephemeral_pub: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut key = domain_hash("XCR.STEALTH.OVK.V3", &[ovk, ot_address.as_bytes()]).0;
    let nonce_full = domain_hash("XCR.STEALTH.OVK_NONCE.V3", &[ovk, ephemeral_pub]).0;
    let nonce: [u8; 12] = nonce_full[..12].try_into().expect("12 bytes");
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, ot_address.as_bytes(), &mut out);
    zeroize_bytes(&mut key);
    out.extend_from_slice(&tag);
    out
}

/// Opens a sender outgoing-viewing-key (OVK) receipt (`P-03` PQ Carrot).
pub fn open_outgoing_receipt(
    ovk: &[u8; 32],
    ot_address: &Address,
    ephemeral_pub: &[u8; 32],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext.len() < 16 {
        return None;
    }
    let (ct, tag_bytes) = ciphertext.split_at(ciphertext.len() - 16);
    let tag: [u8; 16] = tag_bytes.try_into().ok()?;
    let mut key = domain_hash("XCR.STEALTH.OVK.V3", &[ovk, ot_address.as_bytes()]).0;
    let nonce_full = domain_hash("XCR.STEALTH.OVK_NONCE.V3", &[ovk, ephemeral_pub]).0;
    let nonce: [u8; 12] = nonce_full[..12].try_into().expect("12 bytes");
    let mut pt = ct.to_vec();
    let ok =
        crate::chacha20poly1305::open_in_place(&key, &nonce, ot_address.as_bytes(), &mut pt, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        crate::zeroize_vec(&mut pt);
        return None;
    }
    Some(pt)
}

/// Sender side: derives an unlinkable V3 stealth destination from `recipient`'s public keys and
/// returns `(output, shared_secret, memo_key)`, optionally sealing an OVK outgoing receipt.
pub fn derive_stealth_output_with_ovk(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
    ovk_receipt: Option<(&[u8; 32], &[u8])>,
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    let spend_pt = EdwardsPoint::from_bytes(&recipient.spend_schnorr_pk)?;
    if !spend_pt.is_prime_order() {
        return None;
    }
    let mut ephemeral_secret = domain_hash("XCR.STEALTH.EPH_SK.V1", &[ephemeral_seed]).0;
    let ephemeral_pub = x25519_basepoint(&ephemeral_secret);
    let mut shared = x25519(&ephemeral_secret, &recipient.scan_pub);
    zeroize_bytes(&mut ephemeral_secret);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_m = domain_hash("XCR.STEALTH.KEM_M.V1", &[ephemeral_seed]).0;
    let encapsulated = ML_KEM_768.encapsulate_internal(&recipient.scan_kem_ek, &kem_m);
    zeroize_bytes(&mut kem_m);
    let Ok((mut kem_shared, kem_ciphertext)) = encapsulated else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let mut ss = derive_stealth_shared_secret(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.scan_pub,
        &recipient.scan_kem_ek,
        &recipient.spend_schnorr_pk,
        &recipient.spend_pub,
    )
    .0;
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);

    let mut tweak = stealth_tweak_scalar(&ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(&ss);
    zeroize_bytes(&mut pq_seed);

    let ot_address = one_time_address(&ot_schnorr_pk, &pq_wots_root);
    let view_tag = compute_view_tag_v2(&ss);
    let janus_tag = stealth_janus_tag(
        &ss,
        &ephemeral_pub,
        &kem_ciphertext,
        &ot_schnorr_pk,
        &pq_wots_root,
    );
    let out_ciphertext = match ovk_receipt {
        Some((ovk, receipt)) => seal_outgoing_receipt(ovk, &ot_address, &ephemeral_pub, receipt),
        None => Vec::new(),
    };
    let memo_key = stealth_memo_key_v3(&ss);
    Some((
        StealthOutput {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address: ot_address,
        },
        ss,
        memo_key,
    ))
}

/// Sender side: derives an unlinkable V3 stealth destination from `recipient`'s public keys and
/// returns `(output, shared_secret, memo_key)`.
pub fn derive_stealth_output_with_memo_key(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    derive_stealth_output_with_ovk(recipient, ephemeral_seed, None)
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns it with the `stealth_tweak` witness. `None` if the recipient's ML-KEM or X25519 key is invalid.
pub fn derive_stealth_output(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32])> {
    derive_stealth_output_with_memo_key(recipient, ephemeral_seed)
        .map(|(out, stealth_tweak, _)| (out, stealth_tweak))
}

/// Maximum UTF-8 byte length of an end-to-end encrypted stealth payment memo (`64` bytes).
pub const MAX_STEALTH_MEMO_BYTES: usize = 64;

/// ChaCha20-Poly1305 nonce stored at the front of a memo sealed by [`seal_stealth_memo`].
pub const STEALTH_MEMO_NONCE_LEN: usize = 12;

const STEALTH_MEMO_TAG_LEN: usize = 16;

/// Largest sealed memo on the wire: nonce, ciphertext, and tag.
pub const MAX_SEALED_STEALTH_MEMO_BYTES: usize =
    STEALTH_MEMO_NONCE_LEN + MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN;

/// Seals a short invoice/receipt memo (`<= 64` UTF-8 bytes after trimming, cut at a character
/// boundary) for one stealth output: ChaCha20-Poly1305 under a key derived from that output's
/// `memo_key` (from [`derive_stealth_output_with_memo_key`]), never from `stealth_tweak`, which the
/// recipient publishes when claiming. A fresh 12-byte nonce from the operating system is written
/// in front of the ciphertext and 16-byte tag. The result is empty when `memo` is blank. The same
/// `memo_key` may seal more than one memo; the nonce is what keeps those seals from reusing a
/// keystream. [`open_stealth_memo`] reads that stored nonce.
pub fn seal_stealth_memo(memo_key: &[u8; 32], memo: &str) -> Vec<u8> {
    let plain = trimmed_stealth_memo(memo);
    if plain.is_empty() {
        return Vec::new();
    }
    let mut nonce = [0u8; STEALTH_MEMO_NONCE_LEN];
    while nonce == [0u8; STEALTH_MEMO_NONCE_LEN] {
        crate::os_random_fill(&mut nonce);
    }
    let mut sealed =
        Vec::with_capacity(STEALTH_MEMO_NONCE_LEN + plain.len() + STEALTH_MEMO_TAG_LEN);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&seal_stealth_memo_body(memo_key, plain, &nonce));
    sealed
}

/// Opens a memo sealed by [`seal_stealth_memo`] with the output's `memo_key`. The nonce stored
/// with the ciphertext is tried first. A memo written before nonces were stored (ciphertext and
/// tag only, sealed under an all-zero nonce) is tried only when that fails. `None` if it is not
/// one, was changed, or is not UTF-8.
pub fn open_stealth_memo(memo_key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    let new_min = STEALTH_MEMO_NONCE_LEN + 1 + STEALTH_MEMO_TAG_LEN;
    let new_max = STEALTH_MEMO_NONCE_LEN + MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN;
    if (new_min..=new_max).contains(&sealed.len()) {
        let (nonce_bytes, body) = sealed.split_at(STEALTH_MEMO_NONCE_LEN);
        let mut nonce = [0u8; STEALTH_MEMO_NONCE_LEN];
        nonce.copy_from_slice(nonce_bytes);
        match open_stealth_memo_aead(memo_key, &nonce, body) {
            MemoOpen::Plain(text) => return Some(text),
            // The stored nonce authenticated. Do not treat the same bytes as an old zero-nonce memo.
            MemoOpen::Authenticated => return None,
            MemoOpen::Rejected => {}
        }
    }
    let old_max = MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN;
    if (1 + STEALTH_MEMO_TAG_LEN..=old_max).contains(&sealed.len()) {
        return match open_stealth_memo_aead(memo_key, &[0u8; STEALTH_MEMO_NONCE_LEN], sealed) {
            MemoOpen::Plain(text) => Some(text),
            MemoOpen::Authenticated | MemoOpen::Rejected => None,
        };
    }
    None
}

fn trimmed_stealth_memo(memo: &str) -> &[u8] {
    let trimmed = memo.trim();
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    &trimmed.as_bytes()[..end]
}

fn seal_stealth_memo_body(memo_key: &[u8; 32], plain: &[u8], nonce: &[u8; 12]) -> Vec<u8> {
    let mut body = plain.to_vec();
    let mut key = stealth_memo_aead_key(memo_key);
    let tag = crate::chacha20poly1305::seal_in_place(&key, nonce, STEALTH_MEMO_AAD, &mut body);
    crate::zeroize_bytes(&mut key);
    body.extend_from_slice(&tag);
    body
}

enum MemoOpen {
    Plain(String),
    /// The tag matched and the plaintext is not UTF-8.
    Authenticated,
    Rejected,
}

fn open_stealth_memo_aead(memo_key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8]) -> MemoOpen {
    if sealed.len() < 1 + STEALTH_MEMO_TAG_LEN
        || sealed.len() > MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN
    {
        return MemoOpen::Rejected;
    }
    let (ct, tag_bytes) = sealed.split_at(sealed.len() - STEALTH_MEMO_TAG_LEN);
    let Ok(tag) = <[u8; 16]>::try_from(tag_bytes) else {
        return MemoOpen::Rejected;
    };
    let mut pt = ct.to_vec();
    let mut key = stealth_memo_aead_key(memo_key);
    let ok = crate::chacha20poly1305::open_in_place(&key, nonce, STEALTH_MEMO_AAD, &mut pt, &tag);
    crate::zeroize_bytes(&mut key);
    if !ok {
        crate::zeroize_vec(&mut pt);
        return MemoOpen::Rejected;
    }
    match String::from_utf8(pt) {
        Ok(text) => MemoOpen::Plain(text),
        Err(e) => {
            let mut bytes = e.into_bytes();
            crate::zeroize_vec(&mut bytes);
            MemoOpen::Authenticated
        }
    }
}

/// A memo sealed the old way: ciphertext and tag only, under an all-zero nonce. Tests use this
/// to check that [`open_stealth_memo`] still reads memos already written before nonces were stored.
#[cfg(test)]
fn seal_stealth_memo_legacy_zero_nonce(memo_key: &[u8; 32], memo: &str) -> Vec<u8> {
    seal_stealth_memo_body(
        memo_key,
        trimmed_stealth_memo(memo),
        &[0u8; STEALTH_MEMO_NONCE_LEN],
    )
}

const STEALTH_MEMO_AAD: &[u8] = b"XCR.STEALTH.MEMO.V3";

fn stealth_memo_aead_key(memo_key: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.STEALTH.MEMO_AEAD.V3", &[memo_key]).0
}

/// LEGACY, read-only: opens a memo written by the retired SHA-256 keystream cipher
/// (`XCR.STEALTH.MEMO_ENC.V1`), under whichever key the old sender used (`memo_key`, or `stealth_tweak`
/// for the oldest senders). Only for showing memos on receipts made before the switch to
/// [`seal_stealth_memo`]; nothing writes this format any more.
pub fn open_legacy_stealth_memo_v1(key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.len() < 17 || sealed.len() > MAX_STEALTH_MEMO_BYTES + 16 {
        return None;
    }
    let ct_len = sealed.len() - 16;
    let ct = &sealed[..ct_len];
    let tag = &sealed[ct_len..];
    let expected_mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, ct]).0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        return None;
    }
    let mut ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
    let mut ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[1u8]]).0;
    let mut pt = Vec::with_capacity(ct_len);
    for (i, &b) in ct.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        pt.push(b ^ k);
    }
    zeroize_bytes(&mut ks0);
    zeroize_bytes(&mut ks1);
    match String::from_utf8(pt) {
        Ok(text) => Some(text),
        Err(e) => {
            let mut bytes = e.into_bytes();
            crate::zeroize_vec(&mut bytes);
            None
        }
    }
}

/// Transitional decoder: [`open_stealth_memo`], then [`open_legacy_stealth_memo_v1`] under the
/// same key. Nothing in this workspace calls it; it stays only until the gateway's stealth scan
/// moves to those two. New code calls them explicitly, and with the output's `memo_key` only.
#[doc(hidden)]
pub fn decrypt_stealth_memo(key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    open_stealth_memo(key, sealed).or_else(|| open_legacy_stealth_memo_v1(key, sealed))
}

#[cfg(test)]
pub(crate) fn seal_legacy_stealth_memo_v1(key: &[u8; 32], memo: &str) -> Vec<u8> {
    let pt = memo.as_bytes();
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[1u8]]).0;
    let mut ct: Vec<u8> = pt
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ if i < 32 { ks0[i] } else { ks1[i - 32] })
        .collect();
    let mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, &ct]).0;
    ct.extend_from_slice(&mac[..16]);
    ct
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `compute_view_tag` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn compute_scan_tag(shared_secret_prefix: &[u8]) -> u8 {
    compute_view_tag(shared_secret_prefix)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `matches_view_tag` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn matches_scan_tag(tag: u8, shared_secret_prefix: &[u8]) -> bool {
    matches_view_tag(tag, shared_secret_prefix)
}
// xcr-rename: keep-end

#[cfg(test)]
mod memo_tests {
    use super::*;

    fn output(seed: u8) -> (StealthKeypair, StealthOutput, [u8; 32], [u8; 32]) {
        let kp = StealthKeypair::from_seed(&[seed; 32]);
        let (out, stealth_tweak, memo_key) =
            derive_stealth_output_with_memo_key(&kp.meta_address(), &[seed ^ 0x5a; 32]).unwrap();
        (kp, out, stealth_tweak, memo_key)
    }

    #[test]
    fn a_memo_opens_only_under_its_outputs_memo_key() {
        let (kp, out, stealth_tweak, memo_key) = output(3);
        let sealed = seal_stealth_memo(&memo_key, "  rent for March  ");
        assert_eq!(
            sealed.len(),
            STEALTH_MEMO_NONCE_LEN + "rent for March".len() + 16
        );
        assert_ne!(
            &sealed[..STEALTH_MEMO_NONCE_LEN],
            &[0u8; STEALTH_MEMO_NONCE_LEN]
        );
        let (scan_stealth_tweak, scan_memo_key) = kp.scan_and_open_with_memo_key(&out).unwrap();
        assert_eq!(
            (scan_stealth_tweak, scan_memo_key),
            (stealth_tweak, memo_key)
        );
        assert_eq!(
            open_stealth_memo(&scan_memo_key, &sealed).as_deref(),
            Some("rent for March")
        );
        // The claim witness that goes on chain opens nothing.
        assert_eq!(open_stealth_memo(&stealth_tweak, &sealed), None);
        assert_eq!(open_legacy_stealth_memo_v1(&stealth_tweak, &sealed), None);
        // Another output's key opens nothing; a flipped bit is caught.
        let (_, _, _, other) = output(4);
        assert_eq!(open_stealth_memo(&other, &sealed), None);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(open_stealth_memo(&memo_key, &bad), None);
    }

    #[test]
    fn memo_lengths_and_cut_at_a_character_boundary() {
        let key = [9u8; 32];
        assert!(seal_stealth_memo(&key, "   ").is_empty());
        assert_eq!(seal_stealth_memo(&key, "thanks").len(), 12 + 6 + 16);
        let long = "é".repeat(40); // 80 bytes: cut to 64 = 32 characters
        let sealed = seal_stealth_memo(&key, &long);
        assert_eq!(sealed.len(), STEALTH_MEMO_NONCE_LEN + 64 + 16);
        assert_eq!(open_stealth_memo(&key, &sealed), Some("é".repeat(32)));
        assert_eq!(open_stealth_memo(&key, &sealed[..16]), None);
    }

    #[test]
    fn new_memos_carry_a_fresh_nonce_and_old_zero_nonce_memos_still_open() {
        let key = [9u8; 32];
        let first = seal_stealth_memo(&key, "thanks");
        let second = seal_stealth_memo(&key, "thanks");
        assert_ne!(
            first, second,
            "two seals of one memo must not reuse a nonce"
        );
        assert_ne!(
            &first[..STEALTH_MEMO_NONCE_LEN],
            &[0u8; STEALTH_MEMO_NONCE_LEN]
        );
        assert_eq!(open_stealth_memo(&key, &first).as_deref(), Some("thanks"));
        assert_eq!(open_stealth_memo(&key, &second).as_deref(), Some("thanks"));
        // Ciphertext without its nonce is not a zero-nonce memo.
        assert_eq!(
            open_stealth_memo(&key, &first[STEALTH_MEMO_NONCE_LEN..]),
            None
        );
        let mut bad_nonce = first.clone();
        bad_nonce[0] ^= 0xff;
        assert_eq!(open_stealth_memo(&key, &bad_nonce), None);

        let old = super::seal_stealth_memo_legacy_zero_nonce(&key, "thanks");
        assert_eq!(old.len(), "thanks".len() + 16);
        assert_eq!(open_stealth_memo(&key, &old).as_deref(), Some("thanks"));
        let mut flipped = old.clone();
        flipped[0] ^= 1;
        assert_eq!(open_stealth_memo(&key, &flipped), None);
    }

    #[test]
    fn old_memos_open_only_through_the_named_legacy_path() {
        let key = [7u8; 32];
        let old = seal_legacy_stealth_memo_v1(&key, "old note");
        assert_eq!(open_stealth_memo(&key, &old), None);
        assert_eq!(
            open_legacy_stealth_memo_v1(&key, &old).as_deref(),
            Some("old note")
        );
        let new = seal_stealth_memo(&key, "old note");
        assert_ne!(new, old, "a new memo is not the old keystream");
        assert_eq!(open_legacy_stealth_memo_v1(&key, &new), None);
        assert_eq!(
            decrypt_stealth_memo(&key, &old).as_deref(),
            Some("old note")
        );
        assert_eq!(
            decrypt_stealth_memo(&key, &new).as_deref(),
            Some("old note")
        );
    }

    #[test]
    fn recipient_scan_tag_matches_deterministically_with_one_in_256_false_positive_rate() {
        let secret = domain_hash("XCR.TEST.SCAN_TAG.SECRET", &[b"recipient-shared-secret"]).0;
        let tag = compute_view_tag(&secret);
        assert_eq!(tag, compute_view_tag(&secret));
        assert!(matches_view_tag(tag, &secret));
        assert!(!matches_view_tag(tag.wrapping_add(1), &secret));

        let sample_count = 4_096u32;
        let mut false_positives = 0usize;
        for idx in 0..sample_count {
            let distinct = domain_hash("XCR.TEST.SCAN_TAG.DISTINCT", &[&idx.to_le_bytes()]).0;
            if matches_view_tag(tag, &distinct) {
                false_positives += 1;
            }
        }
        // Expected collisions over 4,096 distinct inputs is `4,096 / 256 = 16` (~0.39%).
        assert!(
            (4..=36).contains(&false_positives),
            "expected ~16/4096 (~1/256) scan-tag collisions, observed {false_positives}"
        );
    }

    #[test]
    fn sr21_view_tag_is_set_from_combined_pq_shared_secret() {
        let (kp, out, ss, _) = output(0x11);
        assert_eq!(out.view_tag, compute_view_tag_v2(&ss));
        assert!(kp.scan_and_open(&out).is_some());
        // Tampering with the PQ Carrot Janus tag rejects the output.
        let mut bad_janus = out.clone();
        bad_janus.janus_tag[0] ^= 1;
        assert!(kp.scan_and_open(&bad_janus).is_none());
    }

    #[test]
    fn sr21_mismatched_view_tag_rejects_before_opening() {
        let (kp, mut out, _, _) = output(0x33);
        out.view_tag ^= 1;
        assert!(kp.scan_and_open(&out).is_none());
        assert!(
            StealthViewKey::from_seed(&[0x33; 32])
                .scan_and_open_with_memo_key(&out)
                .is_none()
        );
    }

    #[test]
    fn stealth_output_canonical_bytes_and_view_key_batch_scan() {
        let kp = StealthKeypair::from_seed(&[0x44; 32]);
        let vk = StealthViewKey::from_seed(&[0x44; 32]);
        assert_eq!(*vk.to_zeroizing_bytes(), vk.to_bytes());
        let ovk = [0x88; 32];
        let (out, ss, _) =
            derive_stealth_output_with_ovk(&kp.meta_address(), &[0x55; 32], Some((&ovk, b"inv-1")))
                .unwrap();
        let bytes = out.to_bytes();
        assert_eq!(StealthOutput::from_bytes(&bytes), Some(out.clone()));
        assert!(StealthOutput::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(StealthOutput::from_bytes(&trailing).is_none());
        let mut bad_ver = bytes;
        bad_ver[0] = 2;
        assert!(StealthOutput::from_bytes(&bad_ver).is_none());

        let (_, other_out, _, _) = output(0x77);
        let res = vk.scan_and_open_many(&[other_out, out]);
        assert_eq!(res, vec![None, Some(ss)]);
    }

    #[test]
    fn stealth_announcement_validation_rejects_low_order_non_canonical_and_bad_kem_len() {
        let (_, out, _, _) = output(0x21);
        assert!(is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &out.kem_ciphertext
        ));

        // Wrong ML-KEM-768 ciphertext lengths must fail.
        assert!(!is_valid_stealth_announcement(&out.ephemeral_pub, &[]));
        assert!(!is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &out.kem_ciphertext[..STEALTH_KEM_CT_BYTES - 1]
        ));
        let mut too_long = out.kem_ciphertext.clone();
        too_long.push(0);
        assert!(!is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &too_long
        ));

        // All low-order torsion points and non-canonical encodings must fail.
        for low in &crate::x25519::X25519_LOW_ORDER_POINTS {
            assert!(!is_valid_stealth_announcement(low, &out.kem_ciphertext));
        }
        let mut high_bit = out.ephemeral_pub;
        high_bit[31] |= 0x80;
        assert!(!is_valid_stealth_announcement(
            &high_bit,
            &out.kem_ciphertext
        ));
        let mut non_canonical_p = [0xffu8; 32];
        non_canonical_p[0] = 0xed;
        non_canonical_p[31] = 0x7f;
        assert!(!is_valid_stealth_announcement(
            &non_canonical_p,
            &out.kem_ciphertext
        ));
    }

    #[test]
    fn stealth_v3_one_time_address_matches_derived_outputs_and_rejects_invalid_points() {
        for seed in [0x12u8, 0x5a, 0x9e] {
            let (kp, out, ss, _) = output(seed);
            let meta = kp.meta_address();
            let derived = stealth_v3_one_time_address(&meta.spend_schnorr_pk, &ss);
            assert_eq!(derived, Some(out.one_time_address));

            // Different shared secret produces a distinct one-time address.
            let mut wrong_ss = ss;
            wrong_ss[0] ^= 1;
            let other = stealth_v3_one_time_address(&meta.spend_schnorr_pk, &wrong_ss);
            assert!(other.is_some());
            assert_ne!(other, Some(out.one_time_address));
        }

        // Identity point (order 1) is not prime-order and must return None.
        let id_bytes = EdwardsPoint::identity().to_bytes();
        assert_eq!(stealth_v3_one_time_address(&id_bytes, &[0x42; 32]), None);

        // Degenerate cancellation `spend_pt + tweak * B == identity` must return None.
        let ss = [0xab; 32];
        let tweak = stealth_tweak_scalar(&ss);
        let neg_tweak_pt = -(EdwardsPoint::mul_basepoint_ct(&tweak));
        assert!(neg_tweak_pt.is_prime_order());
        assert_eq!(
            stealth_v3_one_time_address(&neg_tweak_pt.to_bytes(), &ss),
            None
        );
    }
}
