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

//! Pure safe Rust cryptographic foundation for Credits (`XCR`):
//! - **RFC 6234 SHA-256** (`sha256`) & injective domain-separated tuple hashing (`domain_hash`)
//! - **RFC 9106 Argon2id** memory-hard password hashing over **RFC 7693 BLAKE2b** (`argon2`,
//!   `blake2b`), checked against the RFC test vectors; used for wallet keystores and cash-link PINs
//! - **FIPS 202 SHA-3 / SHAKE** (`keccak`), verified against the full NIST CAVP vector set
//! - **FIPS 204 ML-DSA** lattice signatures (`ml_dsa`) & **FIPS 203 ML-KEM** (`ml_kem`)
//! - **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`hybrid`) & `HybridMultisig` (`multisig`)
//! - **4-flight authenticated hybrid X25519 + ML-KEM-768 handshake** (`hybrid_handshake`) and
//!   replay-windowed AEAD transport channel (`session_cipher`)
//! - **RFC 7748 X25519** (`x25519`) & unlinkable **Stealth Addresses** (`stealth`)
//! - **Twisted Edwards Curve25519** (`edwards25519`) & **Schnorr25519** (`schnorr25519`)
//! - **WOTS+ (`w = 16`) & height-10 Merkle trees** (`wots`, `wots_merkle`) and **FORS-SHA256-32x8**
//!   pure-hash escape signatures (`fors`, `key_rotation_cert`)

#![forbid(unsafe_code)]

pub mod address_text;
pub mod argon2;
pub mod blake2b;
pub mod chacha20poly1305;
pub mod constant_time;
pub mod domain_hash;
pub mod domain_inventory;
pub mod edwards25519;
pub mod fors;
pub mod hash_sig_reserve;
pub mod hybrid;
pub mod hybrid_handshake;
pub mod keccak;
pub mod key_rotation_cert;
pub mod ml_dsa;
pub mod ml_kem;
pub mod multisig;
pub mod os_random;
pub mod schnorr25519;
pub mod session_cipher;
pub mod sha256;
pub mod signing_keys;
pub mod stealth;
pub mod wots;
pub mod wots_merkle;
pub mod x25519;
pub mod zeroize;

pub use address_text::{
    WORD_ADDRESS, WORD_NODE, WORD_PRIVATE, WORD_SHIELDED, address_text_checksum,
    format_address_text, format_node_address, format_payable_address, format_private_address,
    format_shielded_address, is_node_address_text, parse_address_text, parse_node_address,
    parse_payable_address,
};
pub use argon2::{
    Argon2Error, Argon2Params, Argon2Variant, MAX_ARGON2_LANES, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PASSES, argon2, argon2id,
};
pub use blake2b::{Blake2b, blake2b_512, blake2b_into};
pub use constant_time::ct_eq_slice;
pub use domain_hash::{
    chain_domain_hash, chain_domain_hash_384, chain_domain_hash_512, domain_hash, domain_hash_384,
    domain_hash_512,
};
pub use domain_inventory::{ACTIVE as DOMAIN_INVENTORY_ACTIVE, RESERVED_SUCCESSORS};
pub use edwards25519::{EdwardsPoint, PrecomputedPointTable, Scalar};
pub use fors::{
    FORS_SIGNATURE_BYTES, FORS_TREES, ForsFewTimeKeypair, ForsFewTimePublicKey,
    ForsFewTimeSignature, MAX_FORS_ESCAPE_SIGNATURES,
};
pub use hash_sig_reserve::verify_hash_signature;
pub use hybrid::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_CONTEXT, HYBRID_ML_DSA_SIG_BYTES,
    HYBRID_SIGNATURE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, HYBRID_SPEND_AUTH_POLICY,
    HybridKeyBundle, SpendSignatureError, verify_account_spend,
};
pub use hybrid_handshake::{
    AuthenticatedPeer, HANDSHAKE_VERSION, HandshakeAuth, HandshakeAuthError, HandshakeInit,
    HandshakeResp, InitiatorHandshake, PeerIdentity, ResponderHandshake, handshake_network_id,
};
pub use keccak::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, ShakeReader, keccak_f1600,
    sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256,
};
pub use key_rotation_cert::{KeyRotationCert, RotationAuth};
pub use ml_dsa::{
    ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaError, MlDsaParams, MlDsaSecretKey,
    PreparedMlDsaPublicKey,
};
pub use ml_kem::{
    ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_KEM_SHARED_SECRET_BYTES, MlKemDecapsulationKey,
    MlKemError, MlKemParams, PreparedMlKemDecapsKey,
};
pub use multisig::{MAX_MULTISIG_MEMBERS, MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy};
pub use os_random::{OS_RNG_CONTRACT, os_random_16, os_random_32, os_random_fill};
pub use schnorr25519::{schnorr_sign, schnorr_sign_hedged, schnorr_verify};
pub use session_cipher::SessionCipher;
pub use sha256::{SHA256_IV, Sha256, sha256, sha256_compress_words};
pub use signing_keys::{Keypair, PublicKey, Signature, SignatureScheme};
pub use stealth::{
    MAX_SEALED_STEALTH_MEMO_BYTES, MAX_STEALTH_MEMO_BYTES, STEALTH_KEM_CT_BYTES,
    STEALTH_KEM_EK_BYTES, STEALTH_MEMO_NONCE_LEN, STEALTH_META_ADDRESS_BYTES, STEALTH_URI_MAX_LEN,
    STEALTH_VIEW_KEY_BYTES, StealthKeypair, StealthMetaAddress, StealthOutput, StealthViewKey,
    compute_view_tag, decrypt_stealth_memo, derive_stealth_output,
    derive_stealth_output_with_memo_key, matches_view_tag, one_time_address_for,
    open_legacy_stealth_memo_v1, open_stealth_memo, parse_stealth_short_code, seal_stealth_memo,
    stealth_address_id, verify_stealth_claim,
};
pub use wots_merkle::{
    EphemeralLeafStore, OneTimeLeafStore, OneTimeSignError, WOTS_MAX_SIGNATURES,
    WOTS_MERKLE_HEIGHT, WOTS_SIGNATURE_BYTES,
};
pub use x25519::{x25519, x25519_basepoint};
pub use zeroize::{zeroize_bytes, zeroize_slice, zeroize_vec};

mod release_probe;

pub use release_probe::release_probe;

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "split into `signing_keys` and `wots_merkle`")]
pub mod account_keys {
    pub use super::signing_keys::*;
    pub use super::wots_merkle::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `hybrid_handshake` and `session_cipher`"
)]
pub mod aead {
    pub use super::hybrid_handshake::*;
    pub use super::session_cipher::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "split into `constant_time` and `zeroize`")]
pub mod ct {
    pub use super::constant_time::*;
    pub use super::zeroize::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "split into `edwards25519` and `schnorr25519`")]
pub mod edwards {
    pub use super::edwards25519::*;
    pub use super::schnorr25519::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "split into `fors` and `key_rotation_cert`")]
pub mod hash_sig {
    pub use super::fors::*;
    pub use super::key_rotation_cert::*;
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(deprecated)]
pub use fors::ForsStatelessKeypair;
#[allow(deprecated)]
pub use fors::ForsStatelessPublicKey;
#[allow(deprecated)]
pub use fors::ForsStatelessSignature;
#[allow(deprecated)]
pub use stealth::compute_scan_tag;
#[allow(deprecated)]
pub use stealth::matches_scan_tag;
// xcr-rename: keep-end

#[cfg(test)]
mod tests;

/// The network the crate's unit tests sign for.
#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_primitives::ChainDomain =
    xcr_primitives::ChainDomain::new("xcr-crypto-test", xcr_primitives::Hash32([0x2c; 32]));
