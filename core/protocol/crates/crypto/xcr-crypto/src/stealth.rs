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

//! Stealth addresses: unlinkable one-time receiving addresses with 1-byte view tags.

use crate::constant_time::ct_eq_slice;
use crate::hybrid::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use crate::ml_kem::{ML_KEM_768, PreparedMlKemDecapsKey};
use crate::sha256::{chain_domain_hash, domain_hash};
use crate::signing_keys::{Keypair, PublicKey, Signature, SignatureScheme};
use crate::x25519::{x25519, x25519_basepoint};
use crate::zeroize::zeroize_bytes;
use xcr_primitives::{Address, ChainDomain, Hash32};

/// Public stealth address shareable on invoices, profiles and QR codes (`address/private:…`).
///
/// Quantum-safe (`docs/QUANTUM_READINESS.md` item 9, §6.5): the sender derives each output's shared
/// secret from **both** an X25519 exchange with `scan_pub` and an ML-KEM-768 encapsulation to
/// `scan_kem_ek`, so outputs stay unlinkable unless both are broken. `spend_pub` is the
/// commitment of a hybrid Schnorr + ML-DSA-65 spend key, so claims need both signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddress {
    pub scan_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub scan_kem_ek: Vec<u8>,
    /// Commitment to the hybrid spend key bundle (`HybridKeyBundle::commitment`).
    pub spend_pub: [u8; 32],
}

/// ML-KEM-768 encapsulation key length inside a [`StealthMetaAddress`].
pub const STEALTH_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext length inside a [`StealthOutput`].
pub const STEALTH_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Encoded meta-address length: `scan_pub ‖ scan_kem_ek ‖ spend_pub` (1,248 bytes).
pub const STEALTH_META_ADDRESS_BYTES: usize = 32 + STEALTH_KEM_EK_BYTES + 32;
/// Longest printed private address: `address/private:` + hex(meta) + 8-hex checksum.
pub const STEALTH_URI_MAX_LEN: usize =
    crate::address_text::WORD_PRIVATE.len() + 1 + 2 * STEALTH_META_ADDRESS_BYTES + 8;

impl StealthMetaAddress {
    /// Printed prefix (`address/private:`). Prefer [`Self::to_uri`] / [`Self::from_uri`].
    pub const URI_PREFIX: &'static str = "address/private:";

    /// `scan_pub ‖ scan_kem_ek ‖ spend_pub`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEALTH_META_ADDRESS_BYTES);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&self.scan_kem_ek);
        out.extend_from_slice(&self.spend_pub);
        out
    }

    /// Parses `scan_pub ‖ scan_kem_ek ‖ spend_pub`, rejecting an invalid ML-KEM key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_META_ADDRESS_BYTES {
            return None;
        }
        let ek_end = 32 + STEALTH_KEM_EK_BYTES;
        let meta = Self {
            scan_pub: bytes[..32].try_into().ok()?,
            scan_kem_ek: bytes[32..ek_end].to_vec(),
            spend_pub: bytes[ek_end..].try_into().ok()?,
        };
        ML_KEM_768
            .check_encapsulation_key(&meta.scan_kem_ek)
            .then_some(meta)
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

/// On-chain stealth output header: the sender's ephemeral X25519 key, the ML-KEM-768 ciphertext
/// to the recipient, a 1-byte view tag for fast filtering, and the one-time address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutput {
    pub ephemeral_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    pub view_tag: u8,
    pub one_time_address: Address,
}

/// Recipient's private stealth keys: X25519 + ML-KEM-768 scanning keys and a hybrid spend key.
#[derive(Clone)]
pub struct StealthKeypair {
    scan_secret: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_kp: Keypair,
    meta: StealthMetaAddress,
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
    }
}

/// Combines both shared secrets with the transcript into the output's key-derivation value.
pub(crate) fn derive_stealth_tweak(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.SHARED.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
}

/// Derives an independent 32-byte memo encryption key from `(x25519_shared, kem_shared)` so
/// publishing `stealth_tweak` on-chain when claiming a stealth output NEVER reveals encrypted memo contents!
pub(crate) fn stealth_memo_key(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> [u8; 32] {
    domain_hash(
        "XCR.STEALTH.MEMO_KEY.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
    .0
}

pub(crate) fn one_time_address(spend_pub: &[u8; 32], stealth_tweak: &[u8; 32]) -> Address {
    Address(domain_hash("XCR.STEALTH.OT_ADDR.V2", &[spend_pub, stealth_tweak]).0)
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

/// The scanning secrets a stealth seed derives: the X25519 scan secret and the ML-KEM-768 key
/// generation seeds `(d, z)`.
fn scan_key_material(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        domain_hash("XCR.STEALTH.SCAN_SK.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_D.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_Z.V1", &[seed]).0,
    )
}

/// The spend key commitment (`spend_pub`) a stealth seed derives.
fn spend_pub_for_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
    let spend_pub = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed)
        .public_key()
        .merkle_root
        .0;
    zeroize_bytes(&mut spend_seed);
    spend_pub
}

/// Scans one announced output with the scanning keys: recomputes the shared secret from both the
/// X25519 exchange and ML-KEM decapsulation, filters on the view tag and checks the one-time
/// address. Returns `(stealth_tweak, memo_key)` on a match.
fn open_output(
    scan_secret: &[u8; 32],
    prepared_kem_dk: &PreparedMlKemDecapsKey,
    spend_pub: &[u8; 32],
    output: &StealthOutput,
) -> Option<([u8; 32], [u8; 32])> {
    let mut shared = x25519(scan_secret, &output.ephemeral_pub);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    // SR-21: discard ~255/256 candidates before ML-KEM-768 decapsulation.
    if !matches_view_tag(output.view_tag, &shared) {
        zeroize_bytes(&mut shared);
        return None;
    }
    let Ok(mut kem_shared) =
        ML_KEM_768.decapsulate_prepared(prepared_kem_dk, &output.kem_ciphertext)
    else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let mut stealth_tweak = derive_stealth_tweak(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        spend_pub,
    );
    if one_time_address(spend_pub, &stealth_tweak.0) != output.one_time_address {
        zeroize_bytes(&mut shared);
        zeroize_bytes(&mut kem_shared);
        zeroize_bytes(&mut stealth_tweak.0);
        return None;
    }
    let memo_key = stealth_memo_key(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        spend_pub,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    Some((stealth_tweak.0, memo_key))
}

/// Encoded [`StealthViewKey`] length: `scan_secret ‖ kem_d ‖ kem_z ‖ spend_pub` (128 bytes).
pub const STEALTH_VIEW_KEY_BYTES: usize = 128;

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
        Self::from_parts(scan_secret, kem_d, kem_z, spend_pub_for_seed(seed))
    }

    fn from_parts(
        scan_secret: [u8; 32],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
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
                spend_pub,
            },
            scan_secret,
            kem_d,
            kem_z,
            prepared_kem_dk,
        }
    }

    /// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_pub`. Secret: whoever holds it sees your payments.
    pub fn to_bytes(&self) -> [u8; STEALTH_VIEW_KEY_BYTES] {
        let mut out = [0u8; STEALTH_VIEW_KEY_BYTES];
        out[..32].copy_from_slice(&self.scan_secret);
        out[32..64].copy_from_slice(&self.kem_d);
        out[64..96].copy_from_slice(&self.kem_z);
        out[96..].copy_from_slice(&self.meta.spend_pub);
        out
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
        Some(Self::from_parts(part(0), part(1), part(2), part(3)))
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
        open_output(
            &self.scan_secret,
            &self.prepared_kem_dk,
            &self.meta.spend_pub,
            output,
        )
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
        let spend_pub = spend_kp.public_key().merkle_root.0;
        Self {
            scan_secret,
            prepared_kem_dk,
            spend_seed,
            spend_kp,
            meta: StealthMetaAddress {
                scan_pub,
                scan_kem_ek,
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

    /// Scans an announced output and returns `(stealth_tweak, memo_key)` on a match, where `memo_key` is
    /// cryptographically separated from `stealth_tweak` so on-chain claim proofs never expose encrypted memos.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(
            &self.scan_secret,
            &self.prepared_kem_dk,
            &self.meta.spend_pub,
            output,
        )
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

    /// Signs the claim sweeping `one_time_address` into `claimant_account` with the hybrid spend
    /// key. The signature embeds the spend key bundle (5,359 bytes), so it verifies from the
    /// 32-byte `spend_pub` alone.
    pub fn sign_claim(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_account: &Address,
    ) -> Vec<u8> {
        let msg = claim_message(chain, one_time_address, claimant_account);
        let mut kp = self.spend_kp.clone();
        kp.sign_publishing_key_bundle(msg.as_bytes())
            .expect("stealth spend keys are hybrid")
            .to_bytes()
    }
}

/// Verifies a stealth claim: `one_time_address` must be derived from `(spend_pub, stealth_tweak)`, and
/// `claim_signature` must be a valid hybrid (Schnorr **and** ML-DSA-65) signature by the spend key
/// committed to by `spend_pub`. Even the sender, who knows `stealth_tweak`, can't claim.
pub fn verify_stealth_claim(
    chain: &ChainDomain,
    one_time_address: &Address,
    claimant_account: &Address,
    spend_pub: &[u8; 32],
    stealth_tweak: &[u8; 32],
    claim_signature: &[u8],
) -> bool {
    if one_time_address_for(spend_pub, stealth_tweak) != *one_time_address
        || claim_signature.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
    {
        return false;
    }
    let spend_key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32(*spend_pub),
    };
    let msg = claim_message(chain, one_time_address, claimant_account);
    Signature::from_bytes(claim_signature).is_some_and(|sig| spend_key.verify(msg.as_bytes(), &sig))
}

/// The one-time address for `(spend_pub, stealth_tweak)`.
pub fn one_time_address_for(spend_pub: &[u8; 32], stealth_tweak: &[u8; 32]) -> Address {
    one_time_address(spend_pub, stealth_tweak)
}

/// Computes a 1-byte recipient scan tag from `shared_secret_prefix` (for example an X25519 ECDH
/// shared secret) so a scanning recipient can discard ~255/256 unrelated outputs before running
/// ML-KEM-768 decapsulation (`SR-21`).
#[inline]
pub fn compute_view_tag(shared_secret_prefix: &[u8]) -> u8 {
    domain_hash("XCR.STEALTH.SCAN_TAG.V1", &[shared_secret_prefix]).as_bytes()[0]
}

/// Returns `true` when `tag` matches [`compute_view_tag`] for `shared_secret_prefix` (`SR-21`).
#[inline]
pub fn matches_view_tag(tag: u8, shared_secret_prefix: &[u8]) -> bool {
    compute_view_tag(shared_secret_prefix) == tag
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns `(output, stealth_tweak, memo_key)` where `memo_key` is cryptographically independent of the
/// on-chain claim witness `stealth_tweak`.
pub fn derive_stealth_output_with_memo_key(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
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
    let stealth_tweak = derive_stealth_tweak(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    let memo_key = stealth_memo_key(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    // SR-21: tag is derived from the X25519 shared secret only so scanners can early-reject
    // before ML-KEM decapsulation.
    let view_tag = compute_view_tag(&shared);
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    Some((
        StealthOutput {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            one_time_address: one_time_address(&recipient.spend_pub, &stealth_tweak.0),
        },
        stealth_tweak.0,
        memo_key,
    ))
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
    note = "renamed to `derive_stealth_tweak` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub(crate) fn stealth_kdf(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> Hash32 {
    derive_stealth_tweak(
        x25519_shared,
        kem_shared,
        ephemeral_pub,
        kem_ciphertext,
        spend_pub,
    )
}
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
    fn sr21_view_tag_is_set_from_x25519_shared_secret() {
        let (kp, out, _, _) = output(0x11);
        let eph = [0x11u8 ^ 0x5a; 32];
        let mut eph_sk = domain_hash("XCR.STEALTH.EPH_SK.V1", &[&eph]).0;
        let shared = x25519(&eph_sk, &kp.meta_address().scan_pub);
        crate::zeroize_bytes(&mut eph_sk);
        assert_eq!(out.view_tag, compute_view_tag(&shared));
        assert!(kp.scan_and_open(&out).is_some());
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
}
