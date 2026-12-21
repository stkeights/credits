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

//! Scoped session spending keys (`LimitedKeyGrant`, `LimitedKeyAdjustment`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::wire::WireError;
use xcr_crypto::{
    Keypair, P256_SIGNATURE_BYTES, PublicKey, SigSuiteId, Signature, SignatureScheme,
    chain_domain_hash, domain_hash, validate_p256_public_key, verify_p256_prehash_low_s,
    verify_webauthn_p256,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Maximum number of allowed opcodes attached to a [`LimitedKeyGrant`].
pub const MAX_SESSION_OPCODES: usize = 32;
/// Maximum number of per-asset spend caps attached to a [`LimitedKeyGrant`].
pub const MAX_SESSION_ASSET_CAPS: usize = 32;
/// Maximum number of explicit recipients in [`LimitedKeyGrant::allowed_recipients`].
pub const MAX_SESSION_RECIPIENTS: usize = 32;
/// Maximum encoded length of [`LimitedKeyGrant::p256_webauthn_pk`] (uncompressed SEC1 P-256 = 65B).
pub const MAX_SESSION_P256_PK_BYTES: usize = 65;

/// Signature suite identifier reserved for hardware-enclave P-256/WebAuthn session keys (`U-02`).
pub const SESSION_P256_SUITE: SigSuiteId = SigSuiteId::P256WebAuthnSession;

/// Mode tag for a raw low-S ECDSA P-256 prehash signature (`0x06 || 0x01 || sig_rs(64)`).
pub const SESSION_P256_MODE_RAW_PREHASH: u8 = 0x01;
/// Mode tag for a WebAuthn P-256 assertion (`0x06 || 0x02 || auth_len(u16) || auth_data ||
/// client_json_len(u16) || client_data_json || sig_rs(64)`).
pub const SESSION_P256_MODE_WEBAUTHN: u8 = 0x02;
/// Maximum `authenticator_data` length in a WebAuthn session assertion.
pub const MAX_SESSION_WEBAUTHN_AUTH_DATA: usize = 1_024;
/// Maximum `client_data_json` length in a WebAuthn session assertion.
pub const MAX_SESSION_WEBAUTHN_CLIENT_JSON: usize = 2_048;

/// Why a delegated spend violates a [`LimitedKeyGrant`] V3 policy (`08 HIGH-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitedKeyPolicyError {
    /// Recipient is not permitted by `allowed_recipient` or `allowed_recipients`.
    RecipientNotAllowed,
    /// Active opcode is not in the grant's non-empty `allowed_opcodes` whitelist.
    OpcodeNotAllowed { opcode: u16 },
    /// Asset is not listed in the grant's non-empty `per_asset_caps` policy.
    AssetNotAllowed,
    /// Cumulative/requested spend for `asset_id` exceeds its `per_asset_caps` ceiling.
    AssetCapExceeded { cap: Amount, requested: Amount },
    /// Grant carries an invalid SEC1 P-256 public key.
    InvalidP256WebAuthnKey,
    /// Session key signature (Schnorr or P-256/WebAuthn enclave assertion) failed verification.
    BadSessionSignature,
}

impl fmt::Display for LimitedKeyPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecipientNotAllowed => {
                f.write_str("recipient violates limited key allowed_recipients policy")
            }
            Self::OpcodeNotAllowed { opcode } => {
                write!(
                    f,
                    "opcode 0x{opcode:04x} violates limited key allowed_opcodes policy"
                )
            }
            Self::AssetNotAllowed => {
                f.write_str("asset violates limited key per_asset_caps policy")
            }
            Self::AssetCapExceeded { cap, requested } => write!(
                f,
                "spend {} exceeds limited key per-asset cap {}",
                requested.bits(),
                cap.bits()
            ),
            Self::InvalidP256WebAuthnKey => {
                f.write_str("limited key carries an invalid P-256 WebAuthn public key")
            }
            Self::BadSessionSignature => f.write_str("invalid limited key spend signature"),
        }
    }
}

impl core::error::Error for LimitedKeyPolicyError {}

/// Encodes a 64-byte low-S ECDSA P-256 prehash signature for a `p256_webauthn_pk` session grant.
pub fn encode_p256_session_sig(sig_rs: &[u8; P256_SIGNATURE_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + P256_SIGNATURE_BYTES);
    out.push(SESSION_P256_SUITE as u8);
    out.push(SESSION_P256_MODE_RAW_PREHASH);
    out.extend_from_slice(sig_rs);
    out
}

/// Encodes a WebAuthn P-256 assertion for a `p256_webauthn_pk` session grant.
pub fn encode_webauthn_session_sig(
    authenticator_data: &[u8],
    client_data_json: &[u8],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> Result<Vec<u8>, WireError> {
    if authenticator_data.len() > MAX_SESSION_WEBAUTHN_AUTH_DATA {
        return Err(WireError::LengthOverflow {
            len: authenticator_data.len(),
            max: MAX_SESSION_WEBAUTHN_AUTH_DATA,
        });
    }
    if client_data_json.len() > MAX_SESSION_WEBAUTHN_CLIENT_JSON {
        return Err(WireError::LengthOverflow {
            len: client_data_json.len(),
            max: MAX_SESSION_WEBAUTHN_CLIENT_JSON,
        });
    }
    let mut out = Vec::with_capacity(
        2 + 2 + authenticator_data.len() + 2 + client_data_json.len() + P256_SIGNATURE_BYTES,
    );
    out.push(SESSION_P256_SUITE as u8);
    out.push(SESSION_P256_MODE_WEBAUTHN);
    out.extend_from_slice(&(authenticator_data.len() as u16).to_le_bytes());
    out.extend_from_slice(authenticator_data);
    out.extend_from_slice(&(client_data_json.len() as u16).to_le_bytes());
    out.extend_from_slice(client_data_json);
    out.extend_from_slice(sig_rs);
    Ok(out)
}

/// Owner-signed delegation grant bundled with the ephemeral `session_secret` (`xcrlimitkey1_<hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyGrant {
    pub session_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub session_pubkey: PublicKey,
    pub max_spend: Amount,
    pub allowed_recipient: Option<Address>,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub owner_signature_bytes: Vec<u8>,
    /// Optional 32-byte session secret included when exporting `xcrlimitkey1_` to the authorized app.
    pub session_secret: Option<[u8; 32]>,
    /// Optional whitelist of `ConsensusTx` opcodes this session key may invoke (`U-04`).
    pub allowed_opcodes: Vec<u16>,
    /// Optional per-asset `(asset_id, max_amount)` spend caps (`U-04`).
    pub per_asset_caps: Vec<(Hash32, Amount)>,
    /// Optional multi-recipient allowlist extending `allowed_recipient` (`U-04`).
    pub allowed_recipients: Option<Vec<Address>>,
    /// Optional P-256 / WebAuthn public key (compressed 33B or uncompressed 65B,
    /// `SigSuiteId::P256WebAuthnSession`, session-only, `U-02`).
    pub p256_webauthn_pk: Option<Vec<u8>>,
}

impl LimitedKeyGrant {
    pub const PREFIX: &'static str = "xcrlimitkey1_";
    /// Maximum canonical encoded length in bytes of a [`LimitedKeyGrant`].
    pub const MAX_RAW_LEN: usize = 32
        + 32
        + 33
        + 33
        + 16
        + 33
        + 8
        + 16
        + 2
        + crate::wire::MAX_ACCOUNT_SIG_BYTES
        + 33
        + 1
        + 1
        + MAX_SESSION_OPCODES * 2
        + 1
        + MAX_SESSION_ASSET_CAPS * 48
        + 2
        + MAX_SESSION_RECIPIENTS * 32
        + 2
        + MAX_SESSION_P256_PK_BYTES;

    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        owner: &Address,
        owner_pubkey: &PublicKey,
        session_pubkey: &PublicKey,
        max_spend: Amount,
        allowed_recipient: Option<&Address>,
        expiry_unix: u64,
        salt: &[u8; 16],
    ) -> Hash32 {
        let mut rcpt_buf = [0u8; 33];
        if let Some(r) = allowed_recipient {
            rcpt_buf[0] = 1;
            rcpt_buf[1..33].copy_from_slice(r.as_bytes());
        }
        chain_domain_hash(
            "XCR.LIMITED_KEY.GRANT_ID.V2",
            chain,
            &[
                owner.as_bytes(),
                &[owner_pubkey.scheme as u8],
                owner_pubkey.merkle_root.as_bytes(),
                &[session_pubkey.scheme as u8],
                session_pubkey.merkle_root.as_bytes(),
                &max_spend.bits().to_le_bytes(),
                &rcpt_buf,
                &expiry_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Domain-separated grant id committing to all extended `U-02`/`U-04` policy fields.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id_with_policy(
        chain: &ChainDomain,
        owner: &Address,
        owner_pubkey: &PublicKey,
        session_pubkey: &PublicKey,
        max_spend: Amount,
        allowed_recipient: Option<&Address>,
        expiry_unix: u64,
        salt: &[u8; 16],
        allowed_opcodes: &[u16],
        per_asset_caps: &[(Hash32, Amount)],
        allowed_recipients: Option<&[Address]>,
        p256_webauthn_pk: Option<&[u8]>,
    ) -> Hash32 {
        let mut rcpt_buf = [0u8; 33];
        if let Some(r) = allowed_recipient {
            rcpt_buf[0] = 1;
            rcpt_buf[1..33].copy_from_slice(r.as_bytes());
        }
        let mut ops_buf = Vec::with_capacity(allowed_opcodes.len() * 2);
        for op in allowed_opcodes {
            ops_buf.extend_from_slice(&op.to_le_bytes());
        }
        let mut caps_buf = Vec::with_capacity(per_asset_caps.len() * 48);
        for (aid, cap) in per_asset_caps {
            caps_buf.extend_from_slice(aid.as_bytes());
            caps_buf.extend_from_slice(&cap.bits().to_le_bytes());
        }
        let mut list_buf = Vec::new();
        if let Some(list) = allowed_recipients {
            list_buf.push(1);
            for a in list {
                list_buf.extend_from_slice(a.as_bytes());
            }
        } else {
            list_buf.push(0);
        }
        let pk_slice = p256_webauthn_pk.unwrap_or(&[]);
        let has_pk = [u8::from(p256_webauthn_pk.is_some())];
        chain_domain_hash(
            "XCR.LIMITED_KEY.GRANT_ID.V3",
            chain,
            &[
                owner.as_bytes(),
                &[owner_pubkey.scheme as u8],
                owner_pubkey.merkle_root.as_bytes(),
                &[session_pubkey.scheme as u8],
                session_pubkey.merkle_root.as_bytes(),
                &max_spend.bits().to_le_bytes(),
                &rcpt_buf,
                &expiry_unix.to_le_bytes(),
                salt,
                &ops_buf,
                &caps_buf,
                &list_buf,
                &has_pk,
                pk_slice,
            ],
        )
    }

    /// Mints and owner-signs a fresh `LimitedKeyGrant` bounded by `max_spend` and `expiry_unix`
    /// using an explicit `(owner, owner_kp)` pair so rotated accounts sign device-pairing grants
    /// with their active post-rotation keypair instead of the revoked genesis seed (`S1-09`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        if max_spend.is_zero() {
            return Err("limited key max_spend must be > 0");
        }
        let owner_pubkey = owner_kp.public_key();

        let session_secret =
            domain_hash("XCR.LIMITED_KEY.EPH_SK.V1", &[&entropy, owner.as_bytes()]).0;
        let session_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, session_secret);
        let session_pubkey = session_kp.public_key();

        // The salt is published in the grant, so derive it independently instead of exposing
        // half of the entropy that the session secret key is derived from.
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.LIMITED_KEY.SALT.V1", &[&entropy]).0[..16]);

        let session_id = Self::compute_id(
            chain,
            &owner,
            &owner_pubkey,
            &session_pubkey,
            max_spend,
            allowed_recipient.as_ref(),
            expiry_unix,
            &salt,
        );
        let owner_signature_bytes =
            crate::keys::sign_self_contained(owner_kp, session_id.as_bytes());
        Ok(Self {
            session_id,
            owner,
            owner_pubkey,
            session_pubkey,
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret: Some(session_secret),
            allowed_opcodes: Vec::new(),
            per_asset_caps: Vec::new(),
            allowed_recipients: None,
            p256_webauthn_pk: None,
        })
    }

    /// Mints and owner-signs a fresh `LimitedKeyGrant` bounded by `max_spend` and `expiry_unix`.
    pub fn issue(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::keys::account_keypair(owner_master_seed);
        let owner = owner_kp.address();
        Self::issue_for_account(
            chain,
            owner,
            &mut owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
        )
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// `allowed_opcodes`, `per_asset_caps`, `allowed_recipients`, and optional `p256_webauthn_pk`
    /// using an explicit `(owner, owner_kp)` pair for rotated accounts (`S1-09`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_policy_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
    ) -> Result<Self, &'static str> {
        if max_spend.is_zero() {
            return Err("limited key max_spend must be > 0");
        }
        if allowed_opcodes.len() > MAX_SESSION_OPCODES
            || per_asset_caps.len() > MAX_SESSION_ASSET_CAPS
            || allowed_recipients
                .as_ref()
                .is_some_and(|list| list.len() > MAX_SESSION_RECIPIENTS)
        {
            return Err("limited key policy exceeds maximum length");
        }
        let mut seen_assets = BTreeSet::new();
        for (aid, _) in &per_asset_caps {
            if !seen_assets.insert(*aid) {
                return Err("duplicate asset in per_asset_caps");
            }
        }
        if let Some(ref pk) = p256_webauthn_pk
            && (pk.is_empty()
                || pk.len() > MAX_SESSION_P256_PK_BYTES
                || !validate_p256_public_key(pk))
        {
            return Err("invalid P-256 WebAuthn session public key");
        }
        let owner_pubkey = owner_kp.public_key();

        let session_secret =
            domain_hash("XCR.LIMITED_KEY.EPH_SK.V1", &[&entropy, owner.as_bytes()]).0;
        let session_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, session_secret);
        let session_pubkey = session_kp.public_key();

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.LIMITED_KEY.SALT.V1", &[&entropy]).0[..16]);

        let has_ext = !allowed_opcodes.is_empty()
            || !per_asset_caps.is_empty()
            || allowed_recipients.is_some()
            || p256_webauthn_pk.is_some();
        let session_id = if has_ext {
            Self::compute_id_with_policy(
                chain,
                &owner,
                &owner_pubkey,
                &session_pubkey,
                max_spend,
                allowed_recipient.as_ref(),
                expiry_unix,
                &salt,
                &allowed_opcodes,
                &per_asset_caps,
                allowed_recipients.as_deref(),
                p256_webauthn_pk.as_deref(),
            )
        } else {
            Self::compute_id(
                chain,
                &owner,
                &owner_pubkey,
                &session_pubkey,
                max_spend,
                allowed_recipient.as_ref(),
                expiry_unix,
                &salt,
            )
        };
        let owner_signature_bytes =
            crate::keys::sign_self_contained(owner_kp, session_id.as_bytes());
        Ok(Self {
            session_id,
            owner,
            owner_pubkey,
            session_pubkey,
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret: Some(session_secret),
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
        })
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// `allowed_opcodes`, `per_asset_caps`, `allowed_recipients`, and optional `p256_webauthn_pk`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_policy(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::keys::account_keypair(owner_master_seed);
        let owner = owner_kp.address();
        Self::issue_with_policy_for_account(
            chain,
            owner,
            &mut owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
        )
    }

    /// Returns `true` when `p256_webauthn_pk`, if present, is a valid SEC1 P-256 public key.
    pub fn has_valid_session_p256_pk(&self) -> bool {
        match &self.p256_webauthn_pk {
            None => true,
            Some(pk) => {
                debug_assert!(SESSION_P256_SUITE.is_session_only());
                validate_p256_public_key(pk)
            }
        }
    }

    /// Deterministically verifies all V2 & V3 policy restrictions attached to this grant
    /// (`08 HIGH-10`):
    ///
    /// 1. Legacy single `allowed_recipient` (when `Some`).
    /// 2. V3 multi-recipient `allowed_recipients` (when `Some`).
    /// 3. V3 `allowed_opcodes` whitelist (when non-empty).
    /// 4. V3 `per_asset_caps` ceiling (when non-empty: fails closed if `asset_id` is absent or
    ///    `amount` exceeds the cap; pass cumulative spend for `asset_id` on-chain).
    /// 5. Validity of `p256_webauthn_pk` (when `Some`).
    pub fn check_v3_policy(
        &self,
        recipient: &Address,
        opcode: u16,
        asset_id: &Hash32,
        amount: Amount,
    ) -> Result<(), LimitedKeyPolicyError> {
        if let Some(allowed) = self.allowed_recipient
            && allowed != *recipient
        {
            return Err(LimitedKeyPolicyError::RecipientNotAllowed);
        }
        if let Some(list) = &self.allowed_recipients
            && !list.contains(recipient)
        {
            return Err(LimitedKeyPolicyError::RecipientNotAllowed);
        }
        if !self.allowed_opcodes.is_empty() && !self.allowed_opcodes.contains(&opcode) {
            return Err(LimitedKeyPolicyError::OpcodeNotAllowed { opcode });
        }
        if !self.per_asset_caps.is_empty() {
            let Some((_, cap)) = self.per_asset_caps.iter().find(|(aid, _)| aid == asset_id) else {
                return Err(LimitedKeyPolicyError::AssetNotAllowed);
            };
            if amount > *cap {
                return Err(LimitedKeyPolicyError::AssetCapExceeded {
                    cap: *cap,
                    requested: amount,
                });
            }
        }
        if !self.has_valid_session_p256_pk() {
            return Err(LimitedKeyPolicyError::InvalidP256WebAuthnKey);
        }
        Ok(())
    }

    /// Verifies the delegated spend signature over `spend_id` (`08 HIGH-10`):
    ///
    /// - When `p256_webauthn_pk` is `None`, requires `actor_pubkey == self.session_pubkey` and a
    ///   valid signature from `session_pubkey`.
    /// - When `p256_webauthn_pk` is `Some(p256_pk)`, **mandatorily** verifies a
    ///   [`SESSION_P256_SUITE`] (`0x06`) low-S ECDSA P-256 prehash signature (`mode 0x01`) or
    ///   WebAuthn assertion (`mode 0x02`, binding `challenge = spend_id`) against `p256_pk`,
    ///   refusing plain Schnorr bypasses.
    pub fn verify_session_spend_signature(
        &self,
        spend_id: &Hash32,
        actor_pubkey: &PublicKey,
        actor_signature_bytes: &[u8],
    ) -> Result<(), LimitedKeyPolicyError> {
        if let Some(p256_pk) = &self.p256_webauthn_pk {
            if !validate_p256_public_key(p256_pk) {
                return Err(LimitedKeyPolicyError::InvalidP256WebAuthnKey);
            }
            let Some(&suite_byte) = actor_signature_bytes.first() else {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            };
            if suite_byte != SESSION_P256_SUITE as u8 {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            }
            let Some(&mode) = actor_signature_bytes.get(1) else {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            };
            let ok = match mode {
                SESSION_P256_MODE_RAW_PREHASH => {
                    if actor_signature_bytes.len() != 2 + P256_SIGNATURE_BYTES {
                        false
                    } else if let Ok(sig_rs) =
                        <&[u8; P256_SIGNATURE_BYTES]>::try_from(&actor_signature_bytes[2..])
                    {
                        verify_p256_prehash_low_s(p256_pk, &spend_id.0, sig_rs)
                    } else {
                        false
                    }
                }
                SESSION_P256_MODE_WEBAUTHN => {
                    let mut pos = 2usize;
                    let parse_ok = (|| -> Option<bool> {
                        let auth_len = u16::from_le_bytes(
                            actor_signature_bytes.get(pos..pos + 2)?.try_into().ok()?,
                        ) as usize;
                        pos += 2;
                        if auth_len > MAX_SESSION_WEBAUTHN_AUTH_DATA {
                            return None;
                        }
                        let auth_end = pos.checked_add(auth_len)?;
                        let auth_data = actor_signature_bytes.get(pos..auth_end)?;
                        pos = auth_end;
                        let json_len = u16::from_le_bytes(
                            actor_signature_bytes.get(pos..pos + 2)?.try_into().ok()?,
                        ) as usize;
                        pos += 2;
                        if json_len > MAX_SESSION_WEBAUTHN_CLIENT_JSON {
                            return None;
                        }
                        let json_end = pos.checked_add(json_len)?;
                        let client_data_json = actor_signature_bytes.get(pos..json_end)?;
                        pos = json_end;
                        let sig_end = pos.checked_add(P256_SIGNATURE_BYTES)?;
                        if sig_end != actor_signature_bytes.len() {
                            return None;
                        }
                        let sig_rs: &[u8; P256_SIGNATURE_BYTES] =
                            actor_signature_bytes.get(pos..sig_end)?.try_into().ok()?;
                        Some(verify_webauthn_p256(
                            p256_pk,
                            auth_data,
                            client_data_json,
                            spend_id.as_bytes(),
                            sig_rs,
                        ))
                    })();
                    parse_ok.unwrap_or(false)
                }
                _ => false,
            };
            return if ok {
                Ok(())
            } else {
                Err(LimitedKeyPolicyError::BadSessionSignature)
            };
        }

        if *actor_pubkey != self.session_pubkey {
            return Err(LimitedKeyPolicyError::BadSessionSignature);
        }
        let Some(sig) = Signature::from_bytes(actor_signature_bytes) else {
            return Err(LimitedKeyPolicyError::BadSessionSignature);
        };
        if actor_pubkey.verify(spend_id.as_bytes(), &sig) {
            Ok(())
        } else {
            Err(LimitedKeyPolicyError::BadSessionSignature)
        }
    }

    /// Public-only certificate stripped of `session_secret` for network transmission.
    pub fn public_grant(&self) -> Self {
        let mut c = self.clone();
        c.session_secret = None;
        c
    }

    /// Verifies owner authorization over `session_id`.
    ///
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify_grant(&self, chain: &ChainDomain) -> bool {
        self.verify_grant_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_grant_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.max_spend.is_zero()
            || self.owner_signature_bytes.len() > crate::wire::MAX_ACCOUNT_SIG_BYTES
            || self.allowed_opcodes.len() > MAX_SESSION_OPCODES
            || self.per_asset_caps.len() > MAX_SESSION_ASSET_CAPS
            || self
                .allowed_recipients
                .as_ref()
                .is_some_and(|list| list.len() > MAX_SESSION_RECIPIENTS)
            || self
                .p256_webauthn_pk
                .as_ref()
                .is_some_and(|pk| pk.is_empty() || pk.len() > MAX_SESSION_P256_PK_BYTES)
            || !self.has_valid_session_p256_pk()
            || !crate::key_rotation::may_act(keys, &self.owner, &self.owner_pubkey)
        {
            return false;
        }
        let mut seen_assets = BTreeSet::new();
        for (aid, _) in &self.per_asset_caps {
            if !seen_assets.insert(*aid) {
                return false;
            }
        }
        let expected = if self.allowed_opcodes.is_empty()
            && self.per_asset_caps.is_empty()
            && self.allowed_recipients.is_none()
            && self.p256_webauthn_pk.is_none()
        {
            Self::compute_id(
                chain,
                &self.owner,
                &self.owner_pubkey,
                &self.session_pubkey,
                self.max_spend,
                self.allowed_recipient.as_ref(),
                self.expiry_unix,
                &self.salt,
            )
        } else {
            Self::compute_id_with_policy(
                chain,
                &self.owner,
                &self.owner_pubkey,
                &self.session_pubkey,
                self.max_spend,
                self.allowed_recipient.as_ref(),
                self.expiry_unix,
                &self.salt,
                &self.allowed_opcodes,
                &self.per_asset_caps,
                self.allowed_recipients.as_deref(),
                self.p256_webauthn_pk.as_deref(),
            )
        };
        if expected != self.session_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.owner_signature_bytes) else {
            return false;
        };
        self.owner_pubkey.verify(self.session_id.as_bytes(), &sig)
    }

    /// Checked canonical encoding enforcing `MAX_SESSION_*` and `MAX_ACCOUNT_SIG_BYTES`.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, WireError> {
        let sig_max = crate::wire::MAX_ACCOUNT_SIG_BYTES.min(u16::MAX as usize);
        if self.owner_signature_bytes.len() > sig_max {
            return Err(WireError::LengthOverflow {
                len: self.owner_signature_bytes.len(),
                max: sig_max,
            });
        }
        if self.allowed_opcodes.len() > MAX_SESSION_OPCODES {
            return Err(WireError::LengthOverflow {
                len: self.allowed_opcodes.len(),
                max: MAX_SESSION_OPCODES,
            });
        }
        if self.per_asset_caps.len() > MAX_SESSION_ASSET_CAPS {
            return Err(WireError::LengthOverflow {
                len: self.per_asset_caps.len(),
                max: MAX_SESSION_ASSET_CAPS,
            });
        }
        if let Some(list) = &self.allowed_recipients
            && list.len() > MAX_SESSION_RECIPIENTS
        {
            return Err(WireError::LengthOverflow {
                len: list.len(),
                max: MAX_SESSION_RECIPIENTS,
            });
        }
        if let Some(pk) = &self.p256_webauthn_pk {
            if pk.is_empty() {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            if pk.len() > MAX_SESSION_P256_PK_BYTES {
                return Err(WireError::LengthOverflow {
                    len: pk.len(),
                    max: MAX_SESSION_P256_PK_BYTES,
                });
            }
        }
        Ok(self.to_bytes())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(264);
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(self.owner.as_bytes());
        out.push(self.owner_pubkey.scheme as u8);
        out.extend_from_slice(self.owner_pubkey.merkle_root.as_bytes());
        out.push(self.session_pubkey.scheme as u8);
        out.extend_from_slice(self.session_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.max_spend.bits().to_le_bytes());
        match self.allowed_recipient {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(r.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.expiry_unix.to_le_bytes());
        out.extend_from_slice(&self.salt);
        // Length-prefixed: 65 bytes for Schnorr owners, up to 5,359 for hybrid owners.
        out.extend_from_slice(&(self.owner_signature_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.owner_signature_bytes);
        match self.session_secret {
            Some(sk) => {
                out.push(1);
                out.extend_from_slice(&sk);
            }
            None => out.push(0),
        }
        let has_ext = !self.allowed_opcodes.is_empty()
            || !self.per_asset_caps.is_empty()
            || self.allowed_recipients.is_some()
            || self.p256_webauthn_pk.is_some();
        if has_ext {
            out.push(1);
            out.push(self.allowed_opcodes.len() as u8);
            for op in &self.allowed_opcodes {
                out.extend_from_slice(&op.to_le_bytes());
            }
            out.push(self.per_asset_caps.len() as u8);
            for (aid, cap) in &self.per_asset_caps {
                out.extend_from_slice(aid.as_bytes());
                out.extend_from_slice(&cap.bits().to_le_bytes());
            }
            match &self.allowed_recipients {
                None => out.push(0),
                Some(list) => {
                    out.push(1);
                    out.push(list.len() as u8);
                    for addr in list {
                        out.extend_from_slice(addr.as_bytes());
                    }
                }
            }
            match &self.p256_webauthn_pk {
                None => out.push(0),
                Some(pk) => {
                    out.push(1);
                    out.push(pk.len() as u8);
                    out.extend_from_slice(pk);
                }
            }
        }
        out
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the owner's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() < 32 + 32 + 33 + 33 + 16 + 1 + 8 + 16 + 2 + 65 + 1 {
            return None;
        }
        let session_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let owner = Address::from_bytes(raw[32..64].try_into().ok()?);
        let o_scheme = SignatureScheme::from_u8(raw[64])?;
        let o_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let s_scheme = SignatureScheme::from_u8(raw[97])?;
        let s_root = Hash32::from_bytes(raw[98..130].try_into().ok()?);
        let max_spend = Amount::from_bits(u128::from_le_bytes(raw[130..146].try_into().ok()?));
        let mut pos = 146usize;
        let has_rcpt = *raw.get(pos)?;
        pos += 1;
        let allowed_recipient = if has_rcpt == 1 {
            let a = Address::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
            pos += 32;
            Some(a)
        } else if has_rcpt == 0 {
            None
        } else {
            return None;
        };
        let expiry_unix = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let salt: [u8; 16] = raw.get(pos..pos + 16)?.try_into().ok()?;
        pos += 16;
        let sig_len = u16::from_le_bytes(raw.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos += 2;
        if sig_len > crate::wire::MAX_ACCOUNT_SIG_BYTES {
            return None;
        }
        let owner_signature_bytes = raw.get(pos..pos + sig_len)?.to_vec();
        pos += sig_len;
        let has_sk = *raw.get(pos)?;
        pos += 1;
        let session_secret = if has_sk == 1 {
            let sk: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
            pos += 32;
            Some(sk)
        } else if has_sk == 0 {
            None
        } else {
            return None;
        };
        let mut allowed_opcodes = Vec::new();
        let mut per_asset_caps = Vec::new();
        let mut allowed_recipients = None;
        let mut p256_webauthn_pk = None;
        if pos < raw.len() {
            let ext_flag = *raw.get(pos)?;
            pos += 1;
            if ext_flag != 1 {
                return None;
            }
            let n_ops = *raw.get(pos)? as usize;
            pos += 1;
            if n_ops > MAX_SESSION_OPCODES {
                return None;
            }
            allowed_opcodes.reserve(n_ops);
            for _ in 0..n_ops {
                let op = u16::from_le_bytes(raw.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                allowed_opcodes.push(op);
            }
            let n_caps = *raw.get(pos)? as usize;
            pos += 1;
            if n_caps > MAX_SESSION_ASSET_CAPS {
                return None;
            }
            per_asset_caps.reserve(n_caps);
            for _ in 0..n_caps {
                let aid = Hash32::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
                pos += 32;
                let cap = Amount::from_bits(u128::from_le_bytes(
                    raw.get(pos..pos + 16)?.try_into().ok()?,
                ));
                pos += 16;
                per_asset_caps.push((aid, cap));
            }
            match *raw.get(pos)? {
                0 => pos += 1,
                1 => {
                    pos += 1;
                    let n_rcpts = *raw.get(pos)? as usize;
                    pos += 1;
                    if n_rcpts > MAX_SESSION_RECIPIENTS {
                        return None;
                    }
                    let mut list = Vec::with_capacity(n_rcpts);
                    for _ in 0..n_rcpts {
                        let a = Address::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
                        pos += 32;
                        list.push(a);
                    }
                    allowed_recipients = Some(list);
                }
                _ => return None,
            }
            match *raw.get(pos)? {
                0 => pos += 1,
                1 => {
                    pos += 1;
                    let pk_len = *raw.get(pos)? as usize;
                    pos += 1;
                    if pk_len == 0 || pk_len > MAX_SESSION_P256_PK_BYTES {
                        return None;
                    }
                    let pk = raw.get(pos..pos + pk_len)?.to_vec();
                    pos += pk_len;
                    p256_webauthn_pk = Some(pk);
                }
                _ => return None,
            }
            if allowed_opcodes.is_empty()
                && per_asset_caps.is_empty()
                && allowed_recipients.is_none()
                && p256_webauthn_pk.is_none()
            {
                return None;
            }
        }
        if pos != raw.len() {
            return None;
        }
        let g = Self {
            session_id,
            owner,
            owner_pubkey: PublicKey {
                scheme: o_scheme,
                merkle_root: o_root,
            },
            session_pubkey: PublicKey {
                scheme: s_scheme,
                merkle_root: s_root,
            },
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
        };
        g.verify_grant_in(keys, chain).then_some(g)
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > Self::MAX_RAW_LEN * 2 {
            return None;
        }
        Self::from_bytes(chain, &hex_decode(hex_part)?)
    }

    /// Signs a spend order using ONLY the delegated `session_secret` (master seed not required!).
    pub fn sign_session_spend(
        &self,
        chain: &ChainDomain,
        recipient: Address,
        amount: Amount,
        fee_cap: Amount,
        spend_salt: [u8; 16],
    ) -> Result<(Hash32, Vec<u8>), &'static str> {
        let Some(sk) = self.session_secret else {
            return Err("LimitedKeyGrant does not contain private session_secret");
        };
        if self.p256_webauthn_pk.is_some() {
            return Err(
                "P-256 WebAuthn session grants must be signed by the bound P-256 enclave key",
            );
        }
        if let Err(err) = self.check_v3_policy(
            &recipient,
            crate::consensus_tx::opcodes::OP_SESSION_KEYS,
            &Hash32::ZERO,
            amount,
        ) {
            return Err(match err {
                LimitedKeyPolicyError::RecipientNotAllowed => {
                    "recipient violates limited key allowed_recipients policy"
                }
                LimitedKeyPolicyError::OpcodeNotAllowed { .. } => {
                    "opcode violates limited key allowed_opcodes policy"
                }
                LimitedKeyPolicyError::AssetNotAllowed => {
                    "asset violates limited key per_asset_caps policy"
                }
                LimitedKeyPolicyError::AssetCapExceeded { .. } => {
                    "spend exceeds limited key per_asset_caps allowance"
                }
                LimitedKeyPolicyError::InvalidP256WebAuthnKey => {
                    "limited key carries an invalid P-256 WebAuthn public key"
                }
                LimitedKeyPolicyError::BadSessionSignature => "invalid limited key spend signature",
            });
        }
        let mut kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, sk);
        if kp.public_key() != self.session_pubkey {
            return Err("session_secret does not match session_pubkey");
        }
        let spend_id = limited_key_spend_digest(
            chain,
            &self.session_id,
            &recipient,
            amount,
            fee_cap,
            &spend_salt,
        );
        let sig_vec = crate::keys::sign_self_contained(&mut kp, spend_id.as_bytes());
        let signature_bytes = sig_vec;
        Ok((spend_id, signature_bytes))
    }
}

pub fn limited_key_spend_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    recipient: &Address,
    amount: Amount,
    fee_cap: Amount,
    spend_salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.SPEND.V3",
        chain,
        &[
            session_id.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee_cap.bits().to_le_bytes(),
            spend_salt,
        ],
    )
}

pub fn limited_key_revoke_digest(chain: &ChainDomain, session_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.LIMITED_KEY.REVOKE.V2", chain, &[session_id.as_bytes()])
}

/// Signs a session-key revocation digest with the owner's account seed.
pub fn sign_limited_key_revoke(
    chain: &ChainDomain,
    owner_master_seed: &[u8; 32],
    session_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(owner_master_seed);
    let msg = limited_key_revoke_digest(chain, session_id);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
    let signature_bytes = sig_vec;
    (kp.address(), kp.public_key(), signature_bytes)
}

/// What the owner signs to change a limited key's cap and end date. Also the change's id.
pub fn limited_key_adjust_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.ADJUST.V2",
        chain,
        &[
            session_id.as_bytes(),
            &version.to_le_bytes(),
            &max_spend.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
        ],
    )
}

/// An owner's signed change to a limited key's cap and end date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyAdjustment {
    pub tx_id: Hash32,
    pub owner_pubkey: PublicKey,
    pub sig: Vec<u8>,
}

/// Signs a change to `grant`'s cap and end date with the owner's account key.
pub fn sign_limited_key_adjust(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    grant: &LimitedKeyGrant,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> LimitedKeyAdjustment {
    let mut kp = crate::keys::account_keypair(owner_seed);
    let tx_id =
        limited_key_adjust_digest(chain, &grant.session_id, version, max_spend, expiry_unix);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    LimitedKeyAdjustment {
        tx_id,
        owner_pubkey: kp.public_key(),
        sig,
    }
}

/// Checks a change's signature: it must come from the key's owner.
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn verify_limited_key_adjust_sig(
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    verify_limited_key_adjust_sig_in(
        &crate::key_rotation::NotRotated,
        grant,
        owner_pubkey,
        tx_id,
        sig,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn verify_limited_key_adjust_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    crate::key_rotation::may_act(keys, &grant.owner, owner_pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| owner_pubkey.verify(tx_id.as_bytes(), &s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fee_sponsorship::{covered_fee_digest, sign_covered_fee};

    #[test]
    fn scoped_limited_key_enforces_recipient_and_supports_covered_fees() {
        let alice = [0x41; 32];
        let merchant = [0x52; 32];
        let game_server = Address::from_bytes([0x88; 32]);
        let wrong_dest = Address::from_bytes([0x99; 32]);

        let grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(game_server),
            1_900_000_000,
            [7u8; 32],
        )
        .unwrap();
        let parsed = LimitedKeyGrant::from_uri(&crate::TEST_CHAIN, &grant.to_uri()).unwrap();
        assert_eq!(parsed, grant);

        // App can sign for allowed `game_server`, but NOT `wrong_dest`!
        let fee_cap = Amount::from_bits(1_000);
        assert!(
            parsed
                .sign_session_spend(
                    &crate::TEST_CHAIN,
                    wrong_dest,
                    Amount::from_chips(50).unwrap(),
                    fee_cap,
                    [1u8; 16]
                )
                .is_err()
        );
        let (spend_id, sp_sig) = parsed
            .sign_session_spend(
                &crate::TEST_CHAIN,
                game_server,
                Amount::from_chips(50).unwrap(),
                fee_cap,
                [1u8; 16],
            )
            .unwrap();
        assert!(parsed.session_pubkey.verify(
            spend_id.as_bytes(),
            &Signature::from_bytes(&sp_sig).unwrap()
        ));

        // The covered-fee signature verifies:
        let fee = Amount::from_bits(500);
        let (_, sponsor_pk, sponsor_sig) =
            sign_covered_fee(&crate::TEST_CHAIN, &merchant, &spend_id, fee);
        assert!(sponsor_pk.verify(
            covered_fee_digest(&crate::TEST_CHAIN, &spend_id, fee).as_bytes(),
            &Signature::from_bytes(&sponsor_sig).unwrap()
        ));
    }

    #[test]
    fn v3_policy_enforces_allowed_recipients_opcodes_asset_caps_and_p256_webauthn() {
        use crate::consensus_tx::opcodes::{OP_CHEQUES, OP_SESSION_KEYS};

        let alice = [0x41; 32];
        let m1 = Address::from_bytes([0x11; 32]);
        let m2 = Address::from_bytes([0x22; 32]);
        let attacker = Address::from_bytes([0x99; 32]);
        let usdc = Hash32([0x55; 32]);
        let unlisted_asset = Hash32([0x66; 32]);

        let grant = LimitedKeyGrant::issue_with_policy(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(10).unwrap(),
            None,
            1_900_000_000,
            [9u8; 32],
            alloc::vec![OP_SESSION_KEYS],
            alloc::vec![
                (Hash32::ZERO, Amount::from_credits(2).unwrap()),
                (usdc, Amount::from_bits(500)),
            ],
            Some(alloc::vec![m1, m2]),
            None,
        )
        .unwrap();
        let parsed = LimitedKeyGrant::from_bytes(&crate::TEST_CHAIN, &grant.to_bytes()).unwrap();
        assert_eq!(parsed, grant);

        // Allowed recipient, opcode, asset, and amount pass.
        assert_eq!(
            parsed.check_v3_policy(
                &m1,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_credits(2).unwrap()
            ),
            Ok(())
        );
        assert_eq!(
            parsed.check_v3_policy(&m2, OP_SESSION_KEYS, &usdc, Amount::from_bits(500)),
            Ok(())
        );

        // Unauthorized recipient rejected (08 HIGH-10).
        assert_eq!(
            parsed.check_v3_policy(
                &attacker,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_bits(1)
            ),
            Err(LimitedKeyPolicyError::RecipientNotAllowed)
        );
        // Unauthorized opcode rejected.
        assert_eq!(
            parsed.check_v3_policy(&m1, OP_CHEQUES, &Hash32::ZERO, Amount::from_bits(1)),
            Err(LimitedKeyPolicyError::OpcodeNotAllowed { opcode: OP_CHEQUES })
        );
        // Unlisted asset fails closed.
        assert_eq!(
            parsed.check_v3_policy(&m1, OP_SESSION_KEYS, &unlisted_asset, Amount::from_bits(1)),
            Err(LimitedKeyPolicyError::AssetNotAllowed)
        );
        // Per-asset cap exceeded rejected even when below global max_spend (10 XCR).
        assert_eq!(
            parsed.check_v3_policy(
                &m1,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_credits(3).unwrap()
            ),
            Err(LimitedKeyPolicyError::AssetCapExceeded {
                cap: Amount::from_credits(2).unwrap(),
                requested: Amount::from_credits(3).unwrap(),
            })
        );

        // Normal Schnorr session spend verifies cleanly via `verify_session_spend_signature`.
        let (spend_id, sp_sig) = parsed
            .sign_session_spend(
                &crate::TEST_CHAIN,
                m1,
                Amount::from_credits(1).unwrap(),
                Amount::from_bits(1_000),
                [3u8; 16],
            )
            .unwrap();
        assert_eq!(
            parsed.verify_session_spend_signature(&spend_id, &parsed.session_pubkey, &sp_sig),
            Ok(())
        );

        // P-256 WebAuthn session grant refuses Schnorr bypass!
        let p256_pk = xcr_crypto::p256_public_key_from_secret(&[0x07; 32]).unwrap();
        let webauthn_grant = LimitedKeyGrant::issue_with_policy(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(m1),
            1_900_000_000,
            [11u8; 32],
            alloc::vec![OP_SESSION_KEYS],
            alloc::vec![],
            None,
            Some(p256_pk.to_vec()),
        )
        .unwrap();
        assert!(webauthn_grant.verify_grant(&crate::TEST_CHAIN));
        assert!(
            webauthn_grant
                .sign_session_spend(
                    &crate::TEST_CHAIN,
                    m1,
                    Amount::from_bits(100),
                    Amount::from_bits(500),
                    [4u8; 16],
                )
                .is_err()
        );
        // Direct Schnorr sig over `spend_id` MUST be refused when `p256_webauthn_pk` is bound.
        let mut raw_schnorr_kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            webauthn_grant.session_secret.unwrap(),
        );
        let bypass_spend_id = limited_key_spend_digest(
            &crate::TEST_CHAIN,
            &webauthn_grant.session_id,
            &m1,
            Amount::from_bits(100),
            Amount::from_bits(500),
            &[4u8; 16],
        );
        let bypass_sig =
            crate::keys::sign_self_contained(&mut raw_schnorr_kp, bypass_spend_id.as_bytes());
        assert_eq!(
            webauthn_grant.verify_session_spend_signature(
                &bypass_spend_id,
                &webauthn_grant.session_pubkey,
                &bypass_sig,
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );
        // Bogus P-256 suite signature is also refused cleanly (no panic).
        let bad_p256 = encode_p256_session_sig(&[0u8; P256_SIGNATURE_BYTES]);
        assert_eq!(
            webauthn_grant.verify_session_spend_signature(
                &bypass_spend_id,
                &webauthn_grant.session_pubkey,
                &bad_p256,
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );
    }

    #[test]
    fn s1_09_rotated_account_issues_grant_passing_onchain_verification() {
        struct RotatedKeyView {
            account: Address,
            record: crate::key_rotation::KeyRecord,
        }
        impl crate::key_rotation::AccountKeys for RotatedKeyView {
            fn key_record(&self, account: &Address) -> Option<crate::key_rotation::KeyRecord> {
                (*account == self.account).then_some(self.record)
            }
        }

        let genesis_seed = [0x61; 32];
        let owner_addr = crate::keys::account_keypair(&genesis_seed).address();
        let mut rotated_kp = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x62; 32]);
        let view = RotatedKeyView {
            account: owner_addr,
            record: crate::key_rotation::KeyRecord {
                generation: 1,
                active_pubkey: rotated_kp.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
        };

        // Grant issued by the rotated account's active keypair passes on-chain `verify_grant_in`.
        let grant = LimitedKeyGrant::issue_for_account(
            &crate::TEST_CHAIN,
            owner_addr,
            &mut rotated_kp,
            Amount::from_credits(10).unwrap(),
            None,
            2_000_000_000,
            [0x77; 32],
        )
        .unwrap();
        assert_eq!(grant.owner, owner_addr);
        assert_eq!(grant.owner_pubkey, rotated_kp.public_key());
        assert!(grant.verify_grant_in(&view, &crate::TEST_CHAIN));
        // Stateless pre-rotation check rejects because owner_pubkey != genesis key.
        assert!(!grant.verify_grant(&crate::TEST_CHAIN));

        // Grant signed with the revoked genesis seed MUST fail against the rotated key record.
        let revoked_grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &genesis_seed,
            Amount::from_credits(10).unwrap(),
            None,
            2_000_000_000,
            [0x78; 32],
        )
        .unwrap();
        assert!(!revoked_grant.verify_grant_in(&view, &crate::TEST_CHAIN));

        // V3 policy grant issued via `issue_with_policy_for_account` also passes after rotation.
        let v3_grant = LimitedKeyGrant::issue_with_policy_for_account(
            &crate::TEST_CHAIN,
            owner_addr,
            &mut rotated_kp,
            Amount::from_credits(5).unwrap(),
            None,
            2_000_000_000,
            [0x79; 32],
            alloc::vec![crate::consensus_tx::opcodes::OP_SESSION_KEYS],
            alloc::vec![],
            None,
            None,
        )
        .unwrap();
        assert!(v3_grant.verify_grant_in(&view, &crate::TEST_CHAIN));
    }
}
