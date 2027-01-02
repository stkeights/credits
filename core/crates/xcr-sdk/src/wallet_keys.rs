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

//! How a wallet's keys are derived from its 32-byte master seed.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure master-to-subkey derivation tags and stealth/guardian key
//!   derivation now delegate to `xcr-protocol` (`xcr_crypto::wallet_derivation` and
//!   `xcr_contracts::keys`); local network-scoped seed wrapper, signing orchestration, and OS
//!   randomness remain here.

use xcr_consensus::NetworkProfile;
use xcr_contracts::key_rotation::KeyRecord;
use xcr_crypto::{Keypair, PublicKey, SignatureScheme, domain_hash};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32, Transaction, TransactionKind};

pub use xcr_contracts::keys::*;
pub use xcr_crypto::wallet_derivation::{
    HYBRID87_ACCOUNT_KEY_TAG, PQ_GUARDIAN_TAG, SLH_DSA_256S_ACCOUNT_KEY_TAG,
    SLH_DSA_ACCOUNT_KEY_TAG, STEALTH_KEY_TAG, STEALTH_V4_KEY_TAG, account_keypair_for_scheme,
    hybrid87_account_keypair, hybrid87_account_secret, slh_dsa_256s_account_keypair,
    slh_dsa_256s_account_secret, slh_dsa_account_keypair, slh_dsa_account_secret, stealth_keypair,
    stealth_keypair_v4, stealth_keypair_v4_with_kem, stealth_v4_seed, stealth_view_key,
    stealth_view_key_v4,
};
pub use xcr_crypto::{
    AgileSigError, AgileStoredKey, KemSuiteId, MAX_AGILE_SIG_BYTES, SLH_DSA_256S_WIRE_SIG_BYTES,
    StealthKeypairV4, StealthMetaAddressV4, StealthOutputV4, StealthViewKeyV4,
    VersionedKemEnvelope, derive_stealth_output_v4, sign_agile_envelope, verify_agile_signature,
    verify_agile_signature_bytes,
};
pub use xcr_secrets::network_seed::*;

/// Post-lattice NIST Level-5 stateless hash-based account signature scheme (`0x07`, `[S5-E5]`).
pub const POST_LATTICE_ACCOUNT_SCHEME: SignatureScheme = SignatureScheme::SlhDsa256s;

/// An unlocked wallet in an app: its master seed and the seed for the network in use
/// ([`network_seed`]). [`Self::as_bytes`] is the network's seed, so code that signs, receives or
/// shows an address uses the right keys without knowing about networks; the master seed is only
/// for the recovery words and the wallet file ([`Self::master`]). Both are wiped on drop.
///
/// # Examples
///
/// ```
/// use xcr_consensus::NetworkProfile;
/// use xcr_sdk::{UnlockedSeed, ZeroizingSeed, account_keypair};
///
/// let unlocked = UnlockedSeed::new(ZeroizingSeed::new([0x11u8; 32]), NetworkProfile::Mainnet);
/// let kp = account_keypair(unlocked.as_bytes());
/// assert_ne!(unlocked.as_bytes(), unlocked.master());
/// assert_eq!(unlocked.network(), NetworkProfile::Mainnet);
/// assert_eq!(kp.address(), kp.public_key().to_address());
/// ```
pub struct UnlockedSeed {
    master: crate::ZeroizingSeed,
    keys: crate::ZeroizingSeed,
    network: NetworkProfile,
}

impl UnlockedSeed {
    pub fn new(master: crate::ZeroizingSeed, network: NetworkProfile) -> Self {
        let keys = crate::ZeroizingSeed::new(network_seed(master.as_bytes(), network));
        Self {
            master,
            keys,
            network,
        }
    }

    /// The seed for the network in use: what every key comes from.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.keys.as_bytes()
    }

    /// The master seed, the same on every network: recovery words and wallet files only.
    pub fn master(&self) -> &[u8; 32] {
        self.master.as_bytes()
    }

    pub fn network(&self) -> NetworkProfile {
        self.network
    }

    /// What this wallet's signatures commit to: the network in use and its genesis.
    pub fn chain_domain(&self) -> ChainDomain {
        self.network.chain_domain()
    }

    /// Switches to `network`'s keys.
    pub fn set_network(&mut self, network: NetworkProfile) {
        if network != self.network {
            self.keys = crate::ZeroizingSeed::new(network_seed(self.master(), network));
            self.network = network;
        }
    }
}

/// Builds the unsigned fast-path [`Transaction`] for `kind`, attaching the canonical signed `XCRE`
/// expiry header to a `FastTransfer` when `expires_epoch` is `Some` (`Z-10` / `IFR-12`), and
/// returns it together with its id ([`xcr_consensus::tx_signing_digest_for_tx`]).
fn unsigned_fast_transaction(
    chain: &ChainDomain,
    kind: TransactionKind,
    expires_epoch: Option<EpochId>,
) -> Transaction {
    let is_fast_transfer = matches!(kind, TransactionKind::FastTransfer { .. });
    let mut tx = Transaction::new(Hash32::ZERO, kind, Vec::new());
    if is_fast_transfer && let Some(exp) = expires_epoch {
        tx = tx.with_expires_epoch(exp);
    }
    tx.id = xcr_consensus::tx_signing_digest_for_tx(chain, &tx);
    tx
}

#[inline]
fn is_first_spend(kind: &TransactionKind) -> bool {
    matches!(
        kind,
        TransactionKind::FastTransfer { nonce: 0, .. }
            | TransactionKind::BatchFastTransfer { nonce: 0, .. }
    )
}

/// Builds and signs a complete fast-path [`Transaction`] on the network `chain`. A `FastTransfer`
/// carries a signed `XCRE` expiry (`expires_epoch`, mandatory on Mainnet, `Z-10`); a
/// `BatchFastTransfer` already carries its expiry inside `kind`. A hybrid account publishes its
/// key bundle with its first spend (nonce 0, `docs/QUANTUM_READINESS.md` D4); later spends carry
/// only the two signatures and are checked against the bundle in chain state.
pub fn sign_fast_transaction(
    chain: &ChainDomain,
    kp: &mut Keypair,
    kind: TransactionKind,
    expires_epoch: Option<EpochId>,
) -> Transaction {
    let mut tx = unsigned_fast_transaction(chain, kind, expires_epoch);
    tx.signature_bytes = if is_first_spend(&tx.kind) {
        sign_self_contained(kp, tx.id.as_bytes())
    } else {
        kp.sign(tx.id.as_bytes()).to_bytes()
    };
    tx
}

/// Sixteen fresh random bytes for a transaction salt, domain-separated by `tag`. Salts only
/// need to be unique, so this mixes OS randomness with the process id; nothing comes from the
/// seed.
pub fn random_salt16(tag: &str) -> [u8; 16] {
    let os_ent = xcr_crypto::os_random_32();
    let h = domain_hash(tag, &[&os_ent, &std::process::id().to_le_bytes()]).0;
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s
}

/// Signs `message` into canonical self-contained suite-agile wire bytes
/// (`<=` [`MAX_AGILE_SIG_BYTES`], supporting `Hybrid65`, `HybridMlDsa87`, `SlhDsa`, and
/// `SLH-DSA-256s` `0x07` = `29,857 B`).
pub fn sign_agile_account_message(
    kp: &mut Keypair,
    message: &[u8],
) -> Result<Vec<u8>, AgileSigError> {
    sign_agile_envelope(kp, message)
}

/// Verifies a suite-agile self-contained account signature (`Hybrid65`, `HybridMlDsa87`, `SlhDsa`,
/// or `SLH-DSA-256s` `0x07`) against `pubkey`.
pub fn verify_agile_account_message(
    pubkey: &PublicKey,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), AgileSigError> {
    verify_agile_signature_bytes(pubkey, message, sig_bytes, None, None)
}

/// Builds and signs a complete fast-path [`Transaction`] (`FastTransfer` with signed `XCRE` expiry,
/// or `BatchFastTransfer`) using any stateless post-quantum account [`Keypair`] (including
/// accounts rotated to `SLH-DSA-256s` `0x07` or `HybridMlDsa87`, `[S5-E5]`, `Z-10`).
pub fn sign_fast_transaction_agile(
    chain: &ChainDomain,
    kp: &mut Keypair,
    kind: TransactionKind,
    expires_epoch: Option<EpochId>,
) -> Result<Transaction, AgileSigError> {
    let mut tx = unsigned_fast_transaction(chain, kind, expires_epoch);
    let tx_id = tx.id;
    let sig = match kp.public_key().scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 | SignatureScheme::HybridMlDsa87 => {
            if is_first_spend(&tx.kind) {
                sign_agile_envelope(kp, tx_id.as_bytes())?
            } else {
                kp.sign(tx_id.as_bytes()).to_bytes()
            }
        }
        SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s => {
            sign_agile_envelope(kp, tx_id.as_bytes())?
        }
        _ => return Err(AgileSigError::UnsupportedScheme),
    };
    tx.signature_bytes = sig;
    Ok(tx)
}

/// Binds a wallet's persistent on-chain `account_address` to its current active signature scheme
/// and rotation generation (`[S5-E5]`).
///
/// Once an account rotates keys (for example to `SLH-DSA-256s` `0x07`), its on-chain address
/// stays the hash of its *original* key rather than the new key's derived address. Callers in
/// `xcr-wallet`, `xcr-cli`, and `xcr-console` use this descriptor so spends, vaults, and cold
/// signing target `account_address` while signing with [`Self::signing_keypair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotatedAccountBinding {
    pub account_address: Address,
    pub active_scheme: SignatureScheme,
    pub generation: u32,
}

impl RotatedAccountBinding {
    /// Builds the binding from an account address and its on-chain [`KeyRecord`] (`None` before
    /// the account has ever rotated).
    #[inline]
    pub const fn from_key_record(account_address: Address, record: Option<&KeyRecord>) -> Self {
        match record {
            Some(r) => Self {
                account_address,
                active_scheme: r.active_pubkey.scheme,
                generation: r.generation,
            },
            None => Self {
                account_address,
                active_scheme: ACCOUNT_SCHEME,
                generation: 0,
            },
        }
    }

    /// Derives the active signing keypair for this binding from `wallet_seed`.
    pub fn signing_keypair(&self, wallet_seed: &[u8; 32]) -> Option<Keypair> {
        account_keypair_for_scheme(wallet_seed, self.active_scheme)
    }
}

/// Sender helper: derives a Year-80 / Year-150 hardened [`StealthOutputV4`] for `recipient` using
/// fresh OS CSPRNG entropy, returning `(output, kem_shared_secret, memo_key)` wrapped in
/// [`crate::ZeroizingSeed`]s.
pub fn derive_stealth_payment_v4(
    recipient: &StealthMetaAddressV4,
    ovk_receipt: Option<(&[u8; 32], &[u8])>,
) -> Option<(StealthOutputV4, crate::ZeroizingSeed, crate::ZeroizingSeed)> {
    let mut eph_seed = xcr_crypto::os_random_32();
    let res = derive_stealth_output_v4(recipient, &eph_seed, ovk_receipt);
    xcr_secrets::wipe_bytes(&mut eph_seed);
    res.map(|(out, mut kem_ss, mut memo_key)| {
        let ss_wrap = crate::ZeroizingSeed::new(kem_ss);
        let mk_wrap = crate::ZeroizingSeed::new(memo_key);
        xcr_secrets::wipe_bytes(&mut kem_ss);
        xcr_secrets::wipe_bytes(&mut memo_key);
        (out, ss_wrap, mk_wrap)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{SignatureScheme, StealthKeypair};

    #[test]
    fn derivation_is_stable() {
        // Changing these would move every wallet's address: pin them.
        let seed = [42u8; 32];
        assert_eq!(
            legacy_account_keypair(&seed).address(),
            Keypair::from_seed(
                SignatureScheme::AccountSchnorr25519,
                domain_hash("XCR.WALLET.POCKET_KEY.V1", &[&seed]).0
            )
            .address()
        );
        assert_eq!(account_keypair(&seed).public_key().scheme, ACCOUNT_SCHEME);
        assert_ne!(
            account_keypair(&seed).address(),
            legacy_account_keypair(&seed).address()
        );
        assert_eq!(
            account_keypair(&seed).address(),
            Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                domain_hash("XCR.WALLET.POCKET_KEY.V1", &[&seed]).0
            )
            .address()
        );
        assert_eq!(
            stealth_keypair(&seed).meta_address().to_uri(),
            StealthKeypair::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .meta_address()
                .to_uri()
        );
    }

    #[test]
    fn each_network_gets_its_own_keys_from_one_seed() {
        let master = [9u8; 32];
        let nets = [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ];
        let addrs: Vec<_> = nets
            .iter()
            .map(|n| account_keypair(&network_seed(&master, *n)).address())
            .collect();
        // Different on every network, and none is the address the master seed itself gives
        // (which is what wallets used before keys were per network).
        assert_ne!(addrs[0], addrs[1]);
        assert_ne!(addrs[0], addrs[2]);
        assert_ne!(addrs[1], addrs[2]);
        assert!(!addrs.contains(&account_keypair(&master).address()));
        // A signature made with the practice-network key doesn't verify under the mainnet key.
        let mut test_kp = account_keypair(&network_seed(&master, NetworkProfile::TestnetBeta));
        let sig = test_kp.sign(b"pay 5 XCR, nonce 0");
        let main_pk = account_keypair(&network_seed(&master, NetworkProfile::Mainnet)).public_key();
        assert!(!main_pk.verify(b"pay 5 XCR, nonce 0", &sig));
        // Pinned: changing this would move every wallet's address.
        assert_eq!(
            network_seed(&master, NetworkProfile::Mainnet),
            domain_hash(
                "XCR.WALLET.NETWORK_SEED.V1",
                &[b"xcr-mainnet-2027", &master]
            )
            .0
        );
    }

    #[test]
    fn credit_wallet_uses_the_same_keys_as_every_other_wallet() {
        use xcr_primitives::Amount;
        let seed = [7u8; 32];
        let w = crate::CreditWallet::from_master_seed(
            seed,
            Amount::ZERO,
            Amount::ZERO,
            Amount::ZERO,
            86_400_000,
        );
        assert_eq!(w.account_address(), account_keypair(&seed).address());
        assert_eq!(
            w.stealth_meta_address().to_uri(),
            stealth_keypair(&seed).meta_address().to_uri()
        );
    }

    #[test]
    fn sign_fast_transfer_publishes_key_bundle_on_nonce_zero_batch_and_omits_later() {
        use xcr_crypto::Signature;
        use xcr_primitives::{Address, Amount, EpochId, StealthTransferOutput};

        let mut kp = account_keypair(&[0x55; 32]);
        let out = StealthTransferOutput {
            to_stealth: Address::from_bytes([0xaa; 32]),
            stealth_view_tag: 9,
            amount: Amount::from_bits(1_000),
        };
        let batch_n0 = TransactionKind::BatchFastTransfer {
            from: kp.address(),
            outputs: vec![out],
            fee: Amount::from_bits(10),
            nonce: 0,
            expires_epoch: EpochId(25),
        };
        let tx0 = sign_fast_transaction(&crate::TEST_CHAIN, &mut kp, batch_n0, None);
        let (id0, sig0_bytes) = (tx0.id, tx0.signature_bytes);
        let sig0 = Signature::from_bytes(&sig0_bytes).expect("valid hybrid signature");
        assert!(sig0.hybrid_key_bundle().is_some());
        assert!(kp.public_key().verify(id0.as_bytes(), &sig0));

        let batch_n1 = TransactionKind::BatchFastTransfer {
            from: kp.address(),
            outputs: vec![out],
            fee: Amount::from_bits(10),
            nonce: 1,
            expires_epoch: EpochId(25),
        };
        let tx1 = sign_fast_transaction(&crate::TEST_CHAIN, &mut kp, batch_n1, None);
        let (id1, sig1_bytes) = (tx1.id, tx1.signature_bytes);
        let sig1 = Signature::from_bytes(&sig1_bytes).expect("valid compact hybrid signature");
        assert!(sig1.hybrid_key_bundle().is_none());
        assert!(kp.public_key().verify_with_key_bundle(
            id1.as_bytes(),
            &sig1,
            sig0.hybrid_key_bundle().unwrap()
        ));
    }

    #[test]
    fn slh_dsa_256s_account_and_stealth_v4_helpers_roundtrip_and_verify() {
        use xcr_crypto::verify_stealth_claim;
        use xcr_primitives::{Amount, EpochId, TransactionKind};

        let seed = [0x88; 32];
        let mut slh_kp = slh_dsa_256s_account_keypair(&seed);
        assert_eq!(slh_kp.public_key().scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(
            account_keypair_for_scheme(&seed, SignatureScheme::SlhDsa256s)
                .unwrap()
                .public_key(),
            slh_kp.public_key()
        );
        assert!(account_keypair_for_scheme(&seed, SignatureScheme::Ed25519).is_none());

        let msg = b"year-2080 post-lattice transfer";
        let sig_bytes = sign_agile_account_message(&mut slh_kp, msg).unwrap();
        assert_eq!(sig_bytes.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
        assert!(sig_bytes.len() <= MAX_AGILE_SIG_BYTES);
        verify_agile_account_message(&slh_kp.public_key(), msg, &sig_bytes).unwrap();
        assert!(
            verify_agile_account_message(&slh_kp.public_key(), b"tampered", &sig_bytes).is_err()
        );

        // FastTransfer agile signing under SLH-DSA-256s:
        let kind = TransactionKind::FastTransfer {
            from: slh_kp.address(),
            to_stealth: Address::from_bytes([0xbb; 32]),
            stealth_view_tag: 7,
            amount: Amount::from_bits(500),
            fee: Amount::from_bits(10),
            nonce: 1,
            commitment: Hash32::from_bytes([0xcc; 32]),
            innocence_nullifier: None,
        };
        let signed =
            sign_fast_transaction_agile(&crate::TEST_CHAIN, &mut slh_kp, kind, Some(EpochId(120)))
                .unwrap();
        assert_eq!(signed.expires_epoch(), Some(EpochId(120)));
        assert_eq!(
            signed.id,
            xcr_consensus::tx_signing_digest_for_tx(&crate::TEST_CHAIN, &signed)
        );
        assert_ne!(
            signed.id,
            xcr_consensus::tx_signing_digest(&crate::TEST_CHAIN, &signed.kind)
        );
        let (tx_id, tx_sig) = (signed.id, signed.signature_bytes);
        assert_eq!(tx_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
        verify_agile_account_message(&slh_kp.public_key(), tx_id.as_bytes(), &tx_sig).unwrap();

        // Stealth V4 derivation, watch-only view-key scanning, and spend-bound SLH-DSA-256s claim!
        let mut bob_v4 = stealth_keypair_v4(&[0x91; 32]);
        let bob_meta = bob_v4.meta_address();
        let meta_roundtrip = StealthMetaAddressV4::from_bytes(&bob_meta.to_bytes()).unwrap();
        assert_eq!(meta_roundtrip, bob_meta);

        let (output, sender_ss, sender_memo_key) =
            derive_stealth_payment_v4(&bob_meta, None).unwrap();
        let out_roundtrip = StealthOutputV4::from_bytes(&output.to_bytes()).unwrap();
        assert_eq!(out_roundtrip, output);

        let bob_vk = stealth_view_key_v4(&[0x91; 32]);
        let (vk_ss, vk_memo_key) = bob_vk.scan_and_open_v4(&output).unwrap();
        assert_eq!(&vk_ss, sender_ss.as_bytes());
        assert_eq!(&vk_memo_key, sender_memo_key.as_bytes());

        let (recv_ss, _) = bob_v4.scan_and_open_v4(&output).unwrap();
        let claimant = slh_kp.address();
        let claim = bob_v4.sign_claim_v4(&crate::TEST_CHAIN, &output, &claimant, &recv_ss);
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &output.one_time_address,
            &claimant,
            &claim
        ));
    }

    #[test]
    fn golden_parity_all_seven_pq_custody_derivations_delegate_to_protocol() {
        use crate::guardian_keys::{
            GUARDIAN_STATELESS_HYBRID87_TAG, GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
            GUARDIAN_STATELESS_SLH_DSA_TAG, StatelessGuardianKey,
        };
        use xcr_crypto::domain_hash_shake256_256;
        use xcr_crypto::wallet_derivation as wd;

        let wallet_seed = [0x42u8; 32];
        let guardian_seed = [0x99u8; 32];
        let owner = account_keypair(&wallet_seed).address();
        let generation = 7u32;

        // 1. SLH-DSA-256s account derivation (`XCR.WALLET.SLH_DSA_256S_KEY.V1`)
        assert_eq!(
            SLH_DSA_256S_ACCOUNT_KEY_TAG,
            "XCR.WALLET.SLH_DSA_256S_KEY.V1"
        );
        let expected_slh256 =
            domain_hash_shake256_256("XCR.WALLET.SLH_DSA_256S_KEY.V1", &[&wallet_seed]).0;
        assert_eq!(
            slh_dsa_256s_account_secret(&wallet_seed).as_bytes(),
            &expected_slh256
        );
        assert_eq!(
            slh_dsa_256s_account_secret(&wallet_seed).as_bytes(),
            wd::slh_dsa_256s_account_secret(&wallet_seed).as_bytes()
        );
        assert_eq!(
            slh_dsa_256s_account_keypair(&wallet_seed).public_key(),
            Keypair::from_seed(SignatureScheme::SlhDsa256s, expected_slh256).public_key()
        );
        assert_eq!(
            account_keypair_for_scheme(&wallet_seed, SignatureScheme::SlhDsa256s)
                .unwrap()
                .public_key(),
            wd::slh_dsa_256s_account_keypair(&wallet_seed).public_key()
        );

        // 2. HybridMlDsa87 account derivation (`XCR.WALLET.HYBRID87_KEY.V1`)
        assert_eq!(HYBRID87_ACCOUNT_KEY_TAG, "XCR.WALLET.HYBRID87_KEY.V1");
        let expected_h87 =
            domain_hash_shake256_256("XCR.WALLET.HYBRID87_KEY.V1", &[&wallet_seed]).0;
        assert_eq!(
            hybrid87_account_secret(&wallet_seed).as_bytes(),
            &expected_h87
        );
        assert_eq!(
            account_keypair_for_scheme(&wallet_seed, SignatureScheme::HybridMlDsa87)
                .unwrap()
                .public_key(),
            Keypair::from_seed(SignatureScheme::HybridMlDsa87, expected_h87).public_key()
        );

        // 3. SLH-DSA-128s account derivation (`XCR.WALLET.SLH_DSA_128S_KEY.V1`)
        assert_eq!(SLH_DSA_ACCOUNT_KEY_TAG, "XCR.WALLET.SLH_DSA_128S_KEY.V1");
        let expected_slh128 =
            domain_hash_shake256_256("XCR.WALLET.SLH_DSA_128S_KEY.V1", &[&wallet_seed]).0;
        assert_eq!(
            slh_dsa_account_secret(&wallet_seed).as_bytes(),
            &expected_slh128
        );
        assert_eq!(
            account_keypair_for_scheme(&wallet_seed, SignatureScheme::SlhDsa)
                .unwrap()
                .public_key(),
            Keypair::from_seed(SignatureScheme::SlhDsa, expected_slh128).public_key()
        );

        // 4. StealthV4 derivation (`XCR.WALLET.STEALTH_V4_KEY.V1`)
        assert_eq!(STEALTH_V4_KEY_TAG, "XCR.WALLET.STEALTH_V4_KEY.V1");
        let expected_sv4 =
            domain_hash_shake256_256("XCR.WALLET.STEALTH_V4_KEY.V1", &[&wallet_seed]).0;
        assert_eq!(stealth_v4_seed(&wallet_seed).as_bytes(), &expected_sv4);
        assert_eq!(
            stealth_keypair_v4(&wallet_seed).meta_address(),
            StealthKeypairV4::from_seed(&expected_sv4).meta_address()
        );
        assert_eq!(
            stealth_keypair_v4_with_kem(&wallet_seed, KemSuiteId::X25519MlKem768)
                .unwrap()
                .meta_address(),
            wd::stealth_keypair_v4_with_kem(&wallet_seed, KemSuiteId::X25519MlKem768)
                .unwrap()
                .meta_address()
        );
        assert_eq!(
            stealth_view_key_v4(&wallet_seed).meta_address(),
            wd::stealth_view_key_v4(&wallet_seed).meta_address()
        );

        // 5-7. StatelessGuardian derivations: SLH-DSA-256s, HybridMlDsa87, SLH-DSA-128s
        assert_eq!(
            GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
            "XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1"
        );
        assert_eq!(
            GUARDIAN_STATELESS_HYBRID87_TAG,
            "XCR.GUARDIAN.STATELESS_HYBRID87.V1"
        );
        assert_eq!(
            GUARDIAN_STATELESS_SLH_DSA_TAG,
            "XCR.GUARDIAN.STATELESS_SLH_DSA.V1"
        );

        for (scheme, tag) in [
            (
                SignatureScheme::SlhDsa256s,
                "XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1",
            ),
            (
                SignatureScheme::HybridMlDsa87,
                "XCR.GUARDIAN.STATELESS_HYBRID87.V1",
            ),
            (SignatureScheme::SlhDsa, "XCR.GUARDIAN.STATELESS_SLH_DSA.V1"),
        ] {
            let expected_seed = domain_hash_shake256_256(
                tag,
                &[&guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
            )
            .0;
            let expected_pk = Keypair::from_seed(scheme, expected_seed).public_key();
            let sdk_guardian = StatelessGuardianKey::derive_with_scheme(
                scheme,
                &guardian_seed,
                &owner,
                generation,
            )
            .unwrap();
            let proto_kp = wd::stateless_guardian_keypair_for_scheme(
                scheme,
                &guardian_seed,
                &owner,
                generation,
            )
            .unwrap();
            assert_eq!(sdk_guardian.public_key(), expected_pk, "{scheme:?}");
            assert_eq!(
                sdk_guardian.public_key(),
                proto_kp.public_key(),
                "{scheme:?}"
            );
            assert_eq!(
                sdk_guardian
                    .keypair(&guardian_seed, &owner)
                    .unwrap()
                    .public_key(),
                expected_pk,
                "{scheme:?}"
            );
        }
        // Unsupported schemes still return None identically across both dispatchers.
        assert!(
            account_keypair_for_scheme(&wallet_seed, SignatureScheme::WotsPlusMerkle).is_none()
        );
        assert!(
            StatelessGuardianKey::derive_with_scheme(
                SignatureScheme::WotsPlusMerkle,
                &guardian_seed,
                &owner,
                generation,
            )
            .is_none()
        );
    }
}
