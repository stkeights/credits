// Frozen. A change here breaks the network.
//! Canonical `ConsensusTx` transaction envelope decoupled from `NodeRpcRequest`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits to `ConsensusTx` v1 framing, active opcodes, or
//!   `MODE_COMMIT_REVEAL` fork mainnet; post-launch evolution is safe ONLY via governed activation
//!   of `extensions`, reserved opcodes (`0x0100..=0x0102`), or `MODE_THRESHOLD_LWE_RESERVED`.
//!
//! Includes:
//! - `E-01` [`AccessList`] with strictly ascending unique read/write keys (`MAX_ACCESS_LIST_KEYS`).
//! - `G-02` [`BuilderTip`] using compact [`AccountRef`] and `VarU128` amount encoding.
//! - `F-03` optional [`PaymasterVoucher`].
//! - `Q-04` [`EncryptedEnvelope`] for commit-reveal and reserved threshold-LWE encrypted mempools.
//! - [`opcodes`] covering all 38 contract families plus `OP_VERIFY_EXTENSION_BATCH`,
//!   `OP_ORACLE_CURSE`, and `OP_CENSORSHIP_VETO`.

use alloc::vec::Vec;
use xcr_codec::account_ref::{AccountRef, AccountRefCodec};
use xcr_codec::wire::{Bytes, Codec, Flag, U8, U16, UniqueSorted32, VarU64, VarU128, WireError};
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Amount, ChainDomain, EpochId, Hash32, ShardId};

use crate::fee_sponsorship::PaymasterVoucher;
use crate::wire::Hash;

/// Current canonical [`ConsensusTx`] envelope version.
pub const CONSENSUS_TX_VERSION_V1: u16 = 1;

/// Maximum number of keys in either `read_keys` or `write_keys` of an [`AccessList`].
pub const MAX_ACCESS_LIST_KEYS: usize = 64;

/// Maximum payload length in bytes inside a [`ConsensusTx`].
pub const MAX_CONSENSUS_PAYLOAD_BYTES: usize = 262_144;

/// Maximum trailing extension bytes inside a [`ConsensusTx`].
pub const MAX_CONSENSUS_EXTENSIONS_BYTES: usize = 16_384;

/// Maximum ciphertext length in bytes inside an [`EncryptedEnvelope`].
pub const MAX_ENCRYPTED_CIPHERTEXT_BYTES: usize = 262_144;

/// Domain tag for [`ConsensusTx::tx_id`], completely decoupled from `NodeRpcRequest`.
pub const CONSENSUS_TX_ID_DOMAIN: &str = "XCR.CONSENSUS_TX.V1";

/// Canonical `chain_id_hash` for [`ConsensusTx::chain_id_hash`], bound to `chain`.
pub fn consensus_chain_id_hash(chain: &ChainDomain) -> Hash32 {
    chain_domain_hash("XCR.CONSENSUS_TX.CHAIN_ID.V1", chain, &[])
}

/// Encrypted-mempool mode `0x01`: hash-committed commit-reveal (`Q-04`).
pub const MODE_COMMIT_REVEAL: u8 = 0x01;

/// Encrypted-mempool mode `0x02`: reserved for future threshold-LWE encryption (`Q-04`).
pub const MODE_THRESHOLD_LWE_RESERVED: u8 = 0x02;

/// Canonical `u16` opcodes covering all 38 contract families and protocol hooks.
pub mod opcodes {
    pub const OP_ACCOUNT_REGISTRATION: u16 = 0x0001;
    pub const OP_AMM_POOLS: u16 = 0x0002;
    pub const OP_ATOMIC_SWAP_OFFERS: u16 = 0x0003;
    pub const OP_BUNDLES: u16 = 0x0004;
    pub const OP_BURN_RECEIPTS: u16 = 0x0005;
    pub const OP_CANCELLABLE_SENDS: u16 = 0x0006;
    pub const OP_CHEQUES: u16 = 0x0007;
    pub const OP_COSIGNER_CANCEL: u16 = 0x0008;
    pub const OP_CREDSCRIPT: u16 = 0x0009;
    pub const OP_DEEDS: u16 = 0x000A;
    pub const OP_DEPOSIT_FILTER: u16 = 0x000B;
    pub const OP_DROPS: u16 = 0x000C;
    pub const OP_ENDORSEMENTS: u16 = 0x000D;
    pub const OP_FEE_SPONSORSHIP: u16 = 0x000E;
    pub const OP_FIAT_INDEXED_PAY: u16 = 0x000F;
    pub const OP_FREE_TRANSFERS: u16 = 0x0010;
    pub const OP_GROUP_PLEDGES: u16 = 0x0011;
    pub const OP_GUARDIAN_KEYS: u16 = 0x0012;
    pub const OP_HANDLES: u16 = 0x0013;
    pub const OP_HELD_PAYMENTS: u16 = 0x0014;
    pub const OP_HTLC: u16 = 0x0015;
    pub const OP_INHERITANCE: u16 = 0x0016;
    pub const OP_KEY_ROTATION: u16 = 0x0017;
    pub const OP_LANES: u16 = 0x0018;
    pub const OP_METERED_CHEQUES: u16 = 0x0019;
    pub const OP_MILESTONE_PLEDGES: u16 = 0x001A;
    pub const OP_OFFLINE_ALLOWANCE: u16 = 0x001B;
    pub const OP_ORACLE_FEEDS: u16 = 0x001C;
    pub const OP_ORDER_BOOK: u16 = 0x001D;
    pub const OP_PAYCHAN: u16 = 0x001E;
    pub const OP_POLLS: u16 = 0x001F;
    pub const OP_RECURRING_MANDATES: u16 = 0x0020;
    pub const OP_RESTRICTED_KEYS: u16 = 0x0021;
    pub const OP_SESSION_KEYS: u16 = 0x0022;
    pub const OP_SMART_ORDER_ROUTER: u16 = 0x0023;
    pub const OP_TOKEN_PAYMENTS: u16 = 0x0024;
    pub const OP_TOKENS: u16 = 0x0025;
    pub const OP_VAULT: u16 = 0x0026;

    /// `S-05` hard-turnstile extension-rollup batch verification hook.
    pub const OP_VERIFY_EXTENSION_BATCH: u16 = 0x0100;
    /// `E-04` oracle emergency curse / pause hook.
    pub const OP_ORACLE_CURSE: u16 = 0x0101;
    /// `C-05` censorship-resistance veto hook.
    pub const OP_CENSORSHIP_VETO: u16 = 0x0102;
}

/// Optional deterministic state access list (`E-01`) enabling conflict-free parallel execution.
///
/// Both `read_keys` and `write_keys` MUST be strictly ascending with no duplicates and contain at
/// most [`MAX_ACCESS_LIST_KEYS`] entries each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessList {
    pub read_keys: Vec<Hash32>,
    pub write_keys: Vec<Hash32>,
}

impl AccessList {
    /// Checks length bounds and strict ascending uniqueness of both key lists.
    pub fn validate(&self) -> Result<(), WireError> {
        check_sorted_unique(&self.read_keys, MAX_ACCESS_LIST_KEYS)?;
        check_sorted_unique(&self.write_keys, MAX_ACCESS_LIST_KEYS)?;
        Ok(())
    }

    /// Encodes canonically using [`UniqueSorted32`], leaving `out` unchanged on error.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.validate()?;
        let codec = UniqueSorted32(0..=MAX_ACCESS_LIST_KEYS, Hash);
        codec.try_put(&self.read_keys, out)?;
        codec.try_put(&self.write_keys, out)?;
        Ok(())
    }

    /// Decodes a canonical [`AccessList`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let codec = UniqueSorted32(0..=MAX_ACCESS_LIST_KEYS, Hash);
        let read_keys = codec.take(bytes, &mut cur)?;
        let write_keys = codec.take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            read_keys,
            write_keys,
        })
    }
}

fn check_sorted_unique(keys: &[Hash32], max: usize) -> Result<(), WireError> {
    if keys.len() > max {
        return Err(WireError::LengthOverflow {
            len: keys.len(),
            max,
        });
    }
    if keys.windows(2).any(|w| w[0] >= w[1]) {
        return Err(WireError::NotStrictlySorted);
    }
    Ok(())
}

/// Optional direct priority tip to a block builder (`G-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderTip {
    pub recipient: AccountRef,
    pub amount: Amount,
}

impl BuilderTip {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        AccountRefCodec.try_put(&self.recipient, out)?;
        VarU128.try_put(&self.amount.bits(), out)?;
        Ok(())
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let recipient = AccountRefCodec.take(bytes, &mut cur)?;
        let amount = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        *pos = cur;
        Some(Self { recipient, amount })
    }
}

/// Canonical consensus transaction envelope decoupled from `NodeRpcRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusTx {
    pub version: u16,
    pub opcode: u16,
    pub shard_id: ShardId,
    pub chain_id_hash: Hash32,
    pub expiry_epoch: EpochId,
    pub fee_cap: Amount,
    pub payload: Vec<u8>,
    pub access_list: Option<AccessList>,
    pub builder_tip: Option<BuilderTip>,
    pub paymaster_voucher: Option<PaymasterVoucher>,
    pub extensions: Vec<u8>,
}

impl ConsensusTx {
    /// Encodes `self` into canonical wire bytes using `xcr-codec`, failing with [`WireError`] if
    /// any field exceeds its bound or if `access_list` is not strictly sorted and unique.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if let Some(al) = &self.access_list {
            al.validate()?;
        }
        if self.payload.len() > MAX_CONSENSUS_PAYLOAD_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max: MAX_CONSENSUS_PAYLOAD_BYTES,
            });
        }
        if self.extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        let mut out = Vec::with_capacity(64 + self.payload.len() + self.extensions.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Appends canonical wire bytes for `self` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start_len = out.len();
        let res = (|| {
            U16.try_put(&self.version, out)?;
            U16.try_put(&self.opcode, out)?;
            U16.try_put(&self.shard_id, out)?;
            Hash.try_put(&self.chain_id_hash, out)?;
            VarU64.try_put(&self.expiry_epoch.0, out)?;
            VarU128.try_put(&self.fee_cap.bits(), out)?;
            Bytes(MAX_CONSENSUS_PAYLOAD_BYTES).try_put(&self.payload, out)?;
            match &self.access_list {
                None => Flag.try_put(&false, out)?,
                Some(al) => {
                    Flag.try_put(&true, out)?;
                    al.encode_into(out)?;
                }
            }
            match &self.builder_tip {
                None => Flag.try_put(&false, out)?,
                Some(tip) => {
                    Flag.try_put(&true, out)?;
                    tip.encode_into(out)?;
                }
            }
            match &self.paymaster_voucher {
                None => Flag.try_put(&false, out)?,
                Some(v) => {
                    Flag.try_put(&true, out)?;
                    v.encode_into(out)?;
                }
            }
            Bytes(MAX_CONSENSUS_EXTENSIONS_BYTES).try_put(&self.extensions, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start_len);
        }
        res
    }

    /// Decodes a canonical [`ConsensusTx`], rejecting truncated data, non-canonical varints or
    /// option tags, unsorted/duplicate access lists, oversize fields, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let tx = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(tx)
    }

    /// Decodes a canonical [`ConsensusTx`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let version = U16.take(bytes, &mut cur)?;
        let opcode = U16.take(bytes, &mut cur)?;
        let shard_id = U16.take(bytes, &mut cur)?;
        let chain_id_hash = Hash.take(bytes, &mut cur)?;
        let expiry_epoch = EpochId(VarU64.take(bytes, &mut cur)?);
        let fee_cap = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        let payload = Bytes(MAX_CONSENSUS_PAYLOAD_BYTES).take(bytes, &mut cur)?;
        let access_list = if Flag.take(bytes, &mut cur)? {
            Some(AccessList::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let builder_tip = if Flag.take(bytes, &mut cur)? {
            Some(BuilderTip::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let paymaster_voucher = if Flag.take(bytes, &mut cur)? {
            Some(PaymasterVoucher::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let extensions = Bytes(MAX_CONSENSUS_EXTENSIONS_BYTES).take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            version,
            opcode,
            shard_id,
            chain_id_hash,
            expiry_epoch,
            fee_cap,
            payload,
            access_list,
            builder_tip,
            paymaster_voucher,
            extensions,
        })
    }

    /// Canonical transaction identifier bound to `chain` under `"XCR.CONSENSUS_TX.V1"`.
    ///
    /// Completely decoupled from `NodeRpcRequest`. Panics if `self` cannot be canonically encoded
    /// (see [`Self::try_tx_id`] for the fallible form).
    pub fn tx_id(&self, chain: &ChainDomain) -> Hash32 {
        self.try_tx_id(chain)
            .expect("ConsensusTx must satisfy canonical bounds to compute tx_id")
    }

    /// Fallible form of [`Self::tx_id`].
    pub fn try_tx_id(&self, chain: &ChainDomain) -> Result<Hash32, WireError> {
        let encoded = self.encode()?;
        Ok(chain_domain_hash(
            CONSENSUS_TX_ID_DOMAIN,
            chain,
            &[&encoded],
        ))
    }

    /// Canonical transaction identifier of `self` with `paymaster_voucher: None`, used to bind
    /// [`PaymasterVoucher::tx_id`] to every field of the envelope (`version`, `opcode`,
    /// `shard_id`, `chain_id_hash`, `expiry_epoch`, `fee_cap`, `payload`, `access_list`,
    /// `builder_tip`, `extensions`) without a circular hash dependency on the voucher itself.
    pub fn try_paymaster_tx_id(&self, chain: &ChainDomain) -> Result<Hash32, WireError> {
        let mut unsigned = self.clone();
        unsigned.paymaster_voucher = None;
        unsigned.try_tx_id(chain)
    }
}

/// Encrypted transaction envelope for MEV-resistant mempool submission (`Q-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub mode: u8,
    pub commit_hash: Hash32,
    pub ciphertext: Vec<u8>,
    pub bond_fee: Amount,
}

impl EncryptedEnvelope {
    /// Returns `true` for recognized encryption modes (`MODE_COMMIT_REVEAL` or reserved
    /// `MODE_THRESHOLD_LWE_RESERVED`).
    pub const fn is_valid_mode(mode: u8) -> bool {
        matches!(mode, MODE_COMMIT_REVEAL | MODE_THRESHOLD_LWE_RESERVED)
    }

    /// Canonical wire encoding, rejecting unrecognized encryption modes and oversize ciphertexts.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if !Self::is_valid_mode(self.mode) {
            return Err(WireError::InvalidDiscriminant(self.mode));
        }
        if self.ciphertext.len() > MAX_ENCRYPTED_CIPHERTEXT_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.ciphertext.len(),
                max: MAX_ENCRYPTED_CIPHERTEXT_BYTES,
            });
        }
        let mut out = Vec::with_capacity(40 + self.ciphertext.len());
        U8.try_put(&self.mode, &mut out)?;
        Hash.try_put(&self.commit_hash, &mut out)?;
        Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).try_put(&self.ciphertext, &mut out)?;
        VarU128.try_put(&self.bond_fee.bits(), &mut out)?;
        Ok(out)
    }

    /// Canonical wire decoding (rejects unknown modes, oversize ciphertexts, and trailing bytes).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mode = U8.take(bytes, &mut pos)?;
        if !Self::is_valid_mode(mode) {
            return None;
        }
        let commit_hash = Hash.take(bytes, &mut pos)?;
        let ciphertext = Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).take(bytes, &mut pos)?;
        let bond_fee = Amount::from_bits(VarU128.take(bytes, &mut pos)?);
        (pos == bytes.len()).then_some(Self {
            mode,
            commit_hash,
            ciphertext,
            bond_fee,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Address;

    fn sample_tx() -> ConsensusTx {
        ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            opcode: opcodes::OP_CHEQUES,
            shard_id: 3,
            chain_id_hash: Hash32([0x11; 32]),
            expiry_epoch: EpochId(12_345),
            fee_cap: Amount::from_credits(2).unwrap(),
            payload: vec![1, 2, 3, 4],
            access_list: Some(AccessList {
                read_keys: vec![Hash32([0x01; 32]), Hash32([0x02; 32])],
                write_keys: vec![Hash32([0x10; 32])],
            }),
            builder_tip: Some(BuilderTip {
                recipient: AccountRef::Index(42),
                amount: Amount::from_bits(50_000_000),
            }),
            paymaster_voucher: Some(PaymasterVoucher {
                sponsor: Address::from_bytes([0xaa; 32]),
                payer: Address::from_bytes([0x12; 32]),
                nonce: 7,
                tx_id: Hash32([0x34; 32]),
                token_id: Hash32([0xbb; 32]),
                max_token_fee: Amount::from_bits(1_000_000_000),
                max_xcr_fee: Amount::from_bits(10_000_000),
                expiry_epoch: EpochId(12_500),
                sponsor_sig: vec![0x55; 65],
            }),
            extensions: vec![0xde, 0xad],
        }
    }

    #[test]
    fn consensus_tx_roundtrip_and_tx_id_uniqueness() {
        let tx = sample_tx();
        let encoded = tx.encode().unwrap();
        assert_eq!(ConsensusTx::decode(&encoded), Some(tx.clone()));

        // Trailing byte rejected.
        let mut with_tail = encoded.clone();
        with_tail.push(0);
        assert!(ConsensusTx::decode(&with_tail).is_none());

        // tx_id changes with chain domain and with any field.
        let id1 = tx.tx_id(&crate::TEST_CHAIN);
        let mut other_chain = crate::TEST_CHAIN;
        other_chain.genesis_hash = Hash32([0x01; 32]);
        assert_ne!(id1, tx.tx_id(&other_chain));

        let mut tx2 = tx.clone();
        tx2.shard_id = 4;
        assert_ne!(id1, tx2.tx_id(&crate::TEST_CHAIN));
    }

    #[test]
    fn access_list_rejects_unsorted_and_duplicate_keys() {
        let mut tx = sample_tx();
        tx.access_list = Some(AccessList {
            read_keys: vec![Hash32([0x02; 32]), Hash32([0x01; 32])],
            write_keys: vec![],
        });
        assert_eq!(tx.encode(), Err(WireError::NotStrictlySorted));

        tx.access_list = Some(AccessList {
            read_keys: vec![Hash32([0x02; 32]), Hash32([0x02; 32])],
            write_keys: vec![],
        });
        assert_eq!(tx.encode(), Err(WireError::NotStrictlySorted));
    }

    #[test]
    fn encrypted_envelope_roundtrip_and_mode_check() {
        let env = EncryptedEnvelope {
            mode: MODE_COMMIT_REVEAL,
            commit_hash: Hash32([0x33; 32]),
            ciphertext: vec![9, 8, 7],
            bond_fee: Amount::from_bits(10_000_000),
        };
        let mut raw = env.encode().unwrap();
        assert_eq!(EncryptedEnvelope::decode(&raw), Some(env));
        raw[0] = 0x99;
        assert!(EncryptedEnvelope::decode(&raw).is_none());
    }
}
