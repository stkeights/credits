// SPDX-License-Identifier: AGPL-3.0-only
//! Pure `#![forbid(unsafe_code)]` non-custodial Credits (`XCR`) browser wallet core.
//!
//! All key derivation, `XCRENC06` Argon2id + ChaCha20-Poly1305 vault sealing/opening,
//! stealth receiving meta-address derivation, Bulletproof range proving, and hybrid
//! `Schnorr25519 + ML-DSA-65` transaction signing execute 100% client-side inside the
//! browser WASM sandbox. Private keys never leave the browser.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use xcr_bulletproofs::BulletproofRange64;
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_consensus::{NetworkProfile, plaintext_fast_transfer_commitment, tx_signing_digest};
use xcr_crypto::keystore_codec::{
    KEYSTORE_KDF, KEYSTORE_SLOT_LEN, KeystoreError, PAIRED_WALLET_LEN, open_wallet_bytes,
    seal_paired_wallet_with_entropy,
};
use xcr_crypto::wallet_derivation::{
    account_keypair_for_scheme, derive_marked_seed_from_entropy, network_seed_zeroizing,
    stealth_keypair,
};
use xcr_crypto::{
    Argon2Params, Scalar, SignatureScheme, format_payable_address, parse_payable_address,
    zeroize_bytes,
};
use xcr_primitives::{Amount, Transaction, TransactionKind};
use xcr_state_transition::fast_pay::fast_transfer_commit_tag;
use xcr_wire_protocol::rpc::NodeRpcRequest;

/// Maps numeric network selector (`0` = Mainnet, `1` = TestnetBeta, `2` = LocalDevnet)
/// to a canonical [`NetworkProfile`].
pub fn network_from_id(network_id: u8) -> NetworkProfile {
    match network_id {
        0 => NetworkProfile::Mainnet,
        1 => NetworkProfile::TestnetBeta,
        _ => NetworkProfile::LocalDevnet,
    }
}

/// Public summary derived from a 32-byte master seed for a selected network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedWallet {
    pub master_seed_hex: String,
    pub network: &'static str,
    pub payable_address: String,
    pub address_hex: String,
    pub public_key_hex: String,
    pub stealth_uri: String,
}

impl DerivedWallet {
    /// Serializes to compact JSON without third-party dependencies.
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"master_seed_hex":"{}","network":"{}","payable_address":"{}","address_hex":"{}","public_key_hex":"{}","stealth_uri":"{}"}}"#,
            self.master_seed_hex,
            self.network,
            self.payable_address,
            self.address_hex,
            self.public_key_hex,
            self.stealth_uri,
        )
    }
}

/// Derives a new version-marked (`0x5eed`) Credits master seed from 32 bytes of browser CSPRNG
/// entropy (`crypto.getRandomValues`) and returns its derived public wallet coordinates.
pub fn create_wallet_from_entropy(
    entropy: &[u8; 32],
    network_id: u8,
) -> Result<DerivedWallet, &'static str> {
    let master = derive_marked_seed_from_entropy(entropy)
        .ok_or("failed to derive version-marked master seed")?;
    Ok(derive_wallet_from_master_seed(
        master.as_bytes(),
        network_id,
    ))
}

/// Derives canonical Mainnet/Testnet/Devnet account & Stealth V3 receive coordinates from a
/// 32-byte master seed (matching `xcr-console` and `xcr-desktop` bit-for-bit).
pub fn derive_wallet_from_master_seed(master_seed: &[u8; 32], network_id: u8) -> DerivedWallet {
    let profile = network_from_id(network_id);
    let net_seed = network_seed_zeroizing(master_seed, profile.chain_id());
    let Some(kp) = account_keypair_for_scheme(
        net_seed.as_bytes(),
        SignatureScheme::HybridSchnorr25519MlDsa65,
    ) else {
        // HybridSchnorr25519MlDsa65 derivation is infallible on a 32-byte network seed.
        return DerivedWallet {
            master_seed_hex: hex_encode(master_seed),
            network: "invalid",
            payable_address: String::new(),
            address_hex: String::new(),
            public_key_hex: String::new(),
            stealth_uri: String::new(),
        };
    };
    let addr = kp.address();
    let stealth = stealth_keypair(net_seed.as_bytes());
    let net_name = match profile {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    };
    let pk = kp.public_key();
    let mut pk_bytes = [0u8; 33];
    pk_bytes[0] = pk.scheme as u8;
    pk_bytes[1..].copy_from_slice(pk.merkle_root.as_bytes());
    DerivedWallet {
        master_seed_hex: hex_encode(master_seed),
        network: net_name,
        payable_address: format_payable_address(&addr),
        address_hex: hex_encode(addr.as_bytes()),
        public_key_hex: hex_encode(&pk_bytes),
        stealth_uri: stealth.meta_address().to_uri(),
    }
}

/// Seals `master_seed` into a standard 150-byte `XCRENC06` `.xcrwallet` binary blob
/// (byte-for-byte compatible with `xcr-console` and `xcr-desktop`).
pub fn encrypt_wallet_xcrenc06(
    master_seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    noise_slot: [u8; KEYSTORE_SLOT_LEN],
    slot_index: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    encrypt_wallet_xcrenc06_with_params(
        master_seed,
        passphrase,
        KEYSTORE_KDF,
        salt,
        noise_slot,
        slot_index,
    )
}

/// Parameterized variant of [`encrypt_wallet_xcrenc06`] (used for fast unit tests).
pub fn encrypt_wallet_xcrenc06_with_params(
    master_seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
    salt: [u8; 16],
    noise_slot: [u8; KEYSTORE_SLOT_LEN],
    slot_index: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    if passphrase.len() < 8 {
        return Err(KeystoreError::EmptyPassword);
    }
    seal_paired_wallet_with_entropy(master_seed, passphrase, params, slot_index, salt, noise_slot)
}

/// Opens any recognized `.xcrwallet` binary blob (`XCRENC01`–`XCRENC06` or `XCRSEED1`) and returns
/// its 32-byte master seed.
pub fn decrypt_wallet_blob(raw: &[u8], passphrase: Option<&str>) -> Result<[u8; 32], KeystoreError> {
    let seed = open_wallet_bytes(raw, passphrase)?;
    Ok(*seed.as_bytes())
}

/// Validates a human-readable Credits payable address (`address:...`).
pub fn is_valid_payable_address(text: &str) -> bool {
    parse_payable_address(text.trim()).is_some()
}

/// Client-signed `SubmitBulletproofFastPay` wire request ready to `POST /api/wallet/submit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedFastTransfer {
    pub tx_id_hex: String,
    pub rpc_request_hex: String,
    pub from_payable: String,
    pub to_payable: String,
    pub amount_bits: u128,
    pub fee_bits: u128,
    pub nonce: u64,
}

impl SignedFastTransfer {
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"tx_id_hex":"{}","rpc_request_hex":"{}","from":"{}","to":"{}","amount_bits":"{}","fee_bits":"{}","nonce":{}}}"#,
            self.tx_id_hex,
            self.rpc_request_hex,
            self.from_payable,
            self.to_payable,
            self.amount_bits,
            self.fee_bits,
            self.nonce,
        )
    }
}

/// Builds and signs a complete `FastTransfer` + 672-byte Bulletproof range proof + Hybrid
/// `Schnorr25519 + ML-DSA-65` signature client-side and encodes the exact
/// `NodeRpcRequest::SubmitBulletproofFastPay` wire frame as lowercase hex.
#[allow(clippy::too_many_arguments)]
pub fn sign_fast_transfer(
    master_seed: &[u8; 32],
    network_id: u8,
    to_address_text: &str,
    amount_bits: u128,
    fee_bits: u128,
    nonce: u64,
    prover_entropy: &[u8; 32],
) -> Result<SignedFastTransfer, &'static str> {
    if amount_bits == 0 {
        return Err("amount must be greater than zero");
    }
    if u64::try_from(amount_bits).is_err() {
        return Err("fast-transfer amount exceeds 64-bit Bulletproof range");
    }
    let recipient = parse_payable_address(to_address_text.trim())
        .ok_or("invalid recipient address (expected checksummed address:...)")?;

    let profile = network_from_id(network_id);
    let chain = profile.chain_domain();
    let net_seed = network_seed_zeroizing(master_seed, profile.chain_id());
    let kp = account_keypair_for_scheme(
        net_seed.as_bytes(),
        SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .ok_or("failed to derive hybrid account keypair")?;
    let from = kp.address();
    let amount = Amount::from_bits(amount_bits);
    let fee = Amount::from_bits(fee_bits);

    let (mut blind, _plain_commit) = plaintext_fast_transfer_commitment(&from, nonce, amount);
    let (pedersen_commit, bp) =
        BulletproofRange64::prove(amount, Scalar(blind), 64, prover_entropy)
            .ok_or("Bulletproof range proving failed")?;
    zeroize_bytes(&mut blind);

    let value_commitment = pedersen_commit.to_bytes();
    let bulletproof_672 = bp.to_bytes();
    if bulletproof_672.len() != BulletproofRange64::SERIALIZED_SIZE_64BIT {
        return Err("unexpected Bulletproof serialized length");
    }
    let commitment = fast_transfer_commit_tag(&value_commitment);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: recipient,
        stealth_view_tag: 0,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier: None,
    };
    let tx_id = tx_signing_digest(&chain, &kind);
    let schnorr_aux = xcr_crypto::domain_hash(
        "XCR.WALLET.WASM.SCHNORR_AUX.V1",
        &[prover_entropy, tx_id.as_bytes()],
    );
    let ml_dsa_rnd = xcr_crypto::domain_hash(
        "XCR.WALLET.WASM.MLDSA_RND.V1",
        &[prover_entropy, tx_id.as_bytes()],
    );
    let sig_bytes = kp
        .sign_hybrid_with_aux(
            tx_id.as_bytes(),
            schnorr_aux.as_bytes(),
            ml_dsa_rnd.as_bytes(),
            true,
        )
        .ok_or("hybrid ML-DSA-65 signing failed")?
        .to_bytes();
    let tx = Transaction::new(tx_id, kind, sig_bytes);
    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment,
        bulletproof_672,
    };
    let encoded = req.encode();

    Ok(SignedFastTransfer {
        tx_id_hex: hex_encode(tx_id.as_bytes()),
        rpc_request_hex: hex_encode(&encoded),
        from_payable: format_payable_address(&from),
        to_payable: format_payable_address(&recipient),
        amount_bits,
        fee_bits,
        nonce,
    })
}

/// Decodes a 64-char lowercase/uppercase hex string into a fixed 32-byte array.
pub fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(s.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Escapes a Rust string safely for JSON error payloads.
pub fn json_error(msg: &str) -> String {
    let mut escaped = String::with_capacity(msg.len() + 16);
    escaped.push_str(r#"{"error":""#);
    for ch in msg.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            c if c.is_control() => {}
            c => escaped.push(c),
        }
    }
    escaped.push_str(r#""}"#);
    escaped
}

/// Helper to convert raw bytes to hex string.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

/// Helper to decode raw hex bytes.
pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    hex_decode(hex.trim())
}

/// Helper to format a [`KeystoreError`] as user-friendly text.
pub fn keystore_err_text(err: KeystoreError) -> String {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_encrypt_decrypt_and_sign_fast_transfer_roundtrip() {
        let entropy = [0x42u8; 32];
        let derived = create_wallet_from_entropy(&entropy, 0).expect("derive mainnet wallet");
        assert_eq!(derived.network, "mainnet");
        assert!(derived.payable_address.starts_with("address:"));
        assert!(is_valid_payable_address(&derived.payable_address));
        assert!(!derived.stealth_uri.is_empty());

        let master = parse_hex_32(&derived.master_seed_hex).expect("master hex");
        let fast_params = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let blob = encrypt_wallet_xcrenc06_with_params(
            &master,
            "correct-horse-battery",
            fast_params,
            [0x11; 16],
            [0xaa; KEYSTORE_SLOT_LEN],
            0,
        )
        .expect("encrypt XCRENC06");
        assert_eq!(&blob[..8], b"XCRENC06");

        let opened = decrypt_wallet_blob(&blob, Some("correct-horse-battery"))
            .expect("decrypt XCRENC06");
        assert_eq!(opened, master);
        assert!(decrypt_wallet_blob(&blob, Some("wrong-passphrase")).is_err());

        let derived_again = derive_wallet_from_master_seed(&opened, 0);
        assert_eq!(derived_again.payable_address, derived.payable_address);

        let recipient = create_wallet_from_entropy(&[0x99u8; 32], 0).expect("recipient");
        let signed = sign_fast_transfer(
            &master,
            0,
            &recipient.payable_address,
            1_000_000_000_000,
            500_000_000,
            0,
            &[0x77u8; 32],
        )
        .expect("sign fast transfer");
        let wire = hex_to_bytes(&signed.rpc_request_hex).expect("hex decode wire");
        let decoded = NodeRpcRequest::decode(&wire).expect("decode SubmitBulletproofFastPay");
        match decoded {
            NodeRpcRequest::SubmitBulletproofFastPay {
                tx,
                value_commitment,
                bulletproof_672,
            } => {
                assert_eq!(hex_encode(tx.id.as_bytes()), signed.tx_id_hex);
                assert_eq!(bulletproof_672.len(), 672);
                let commit = xcr_bulletproofs::PedersenCommitment::from_bytes(&value_commitment)
                    .expect("valid pedersen commit");
                let proof = BulletproofRange64::from_bytes(&bulletproof_672, 64).expect("valid bp");
                assert!(proof.verify(&commit, 64), "Bulletproof must verify");
            }
            other => panic!("unexpected RPC request variant: {other:?}"),
        }
    }
}
