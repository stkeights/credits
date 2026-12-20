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

//! Changing an account's key from a wallet (`docs/KEY_ROTATION_PLAN.md`): the account keeps its
//! address, balance, handles and plans, and from the seal that runs the change only the new
//! wallet's key acts for it.
//!
//! **Not available yet.** Nodes refuse both requests until a signalled upgrade switches key
//! rotation on (`docs/UPGRADES.md` §3), and say so. Until then, retire an exposed key by moving
//! to a new wallet (`move-wallet`).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_crypto::SignatureScheme;
use xcr_p2p::{EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, MIN_BASE_FEE_BITS};
use xcr_sdk::RotatedAccountBinding;
use xcr_sdk::key_rotation::{
    KeyRecord, MultisigEscapePolicy, escape_keypair, escape_keypair_shake256,
    plan_escape_key_change, plan_escape_registration, plan_escape_registration_shake256,
    plan_key_change_with_scheme, plan_multisig_escape_policy_fors_shake256,
    plan_multisig_escape_policy_slh_dsa_256s, plan_post_lattice_migration,
};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::wallet_file::{
    WalletFile, cli_chain, cli_keys_seed, cli_sidecar_path, load_master_seed_zeroizing,
    load_wallet_seed_zeroizing,
};

const ACCOUNT_BINDING_MAGIC: [u8; 8] = *b"XCRABND1";
const ACCOUNT_BINDING_BYTES: usize = 8 + 32 + 1 + 4;

fn scheme_from_byte(b: u8) -> Option<SignatureScheme> {
    match b {
        x if x == SignatureScheme::HybridSchnorr25519MlDsa65 as u8 => {
            Some(SignatureScheme::HybridSchnorr25519MlDsa65)
        }
        x if x == SignatureScheme::HybridMlDsa87 as u8 => Some(SignatureScheme::HybridMlDsa87),
        x if x == SignatureScheme::SlhDsa as u8 => Some(SignatureScheme::SlhDsa),
        x if x == SignatureScheme::SlhDsa256s as u8 => Some(SignatureScheme::SlhDsa256s),
        _ => None,
    }
}

/// Network-scoped owner-only sidecar path (`<wallet>.accountbinding`) storing the persistent
/// `(account_address, active_scheme, generation)` binding for a wallet after key rotation
/// (including post-lattice `SLH-DSA-256s` `0x07` migrations; `[S5-E5]`).
pub fn account_binding_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "accountbinding")
}

/// Persists `binding` to `<wallet>.accountbinding` with owner-only permissions so subsequent
/// spends and balance queries automatically target `binding.account_address` using
/// `binding.active_scheme` (`[S5-E5]`).
pub fn save_rotated_account_binding(
    wallet_path: &Path,
    binding: &RotatedAccountBinding,
) -> io::Result<()> {
    let mut buf = [0u8; ACCOUNT_BINDING_BYTES];
    buf[..8].copy_from_slice(&ACCOUNT_BINDING_MAGIC);
    buf[8..40].copy_from_slice(binding.account_address.as_bytes());
    buf[40] = binding.active_scheme as u8;
    buf[41..45].copy_from_slice(&binding.generation.to_le_bytes());
    xcr_sdk::owner_only::write_owner_only_file(&account_binding_path(wallet_path), &buf)
}

/// Loads any persisted [`RotatedAccountBinding`] stored beside `wallet_path`, if present and
/// valid (`[S5-E5]`).
pub fn load_any_rotated_account_binding(wallet_path: &Path) -> Option<RotatedAccountBinding> {
    let raw = xcr_sdk::owner_only::read_owner_only_file(&account_binding_path(wallet_path)).ok()?;
    if raw.len() != ACCOUNT_BINDING_BYTES || raw[..8] != ACCOUNT_BINDING_MAGIC {
        return None;
    }
    let account_address = Address::from_bytes(raw[8..40].try_into().ok()?);
    let active_scheme = scheme_from_byte(raw[40])?;
    let generation = u32::from_le_bytes(raw[41..45].try_into().ok()?);
    Some(RotatedAccountBinding {
        account_address,
        active_scheme,
        generation,
    })
}

/// Loads the persisted [`RotatedAccountBinding`] for `expected_account`, or returns `None` if
/// none is saved or the saved binding targets a different account (`[S5-E5]`).
pub fn load_rotated_account_binding(
    wallet_path: &Path,
    expected_account: Address,
) -> Option<RotatedAccountBinding> {
    load_any_rotated_account_binding(wallet_path).filter(|b| b.account_address == expected_account)
}

/// Resolves the live on-chain [`RotatedAccountBinding`] for `account` (defaulting to the saved
/// binding or `master_seed`'s genesis account address) by querying `GetKeyRecord`, and refreshes
/// `<wallet>.accountbinding` when `wallet_path` is provided (`[S5-E5]`).
pub fn resolve_account_binding(
    wallet_path: Option<&Path>,
    master_seed: &[u8; 32],
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<RotatedAccountBinding> {
    let target = account
        .or_else(|| {
            wallet_path
                .and_then(load_any_rotated_account_binding)
                .map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(master_seed).address());
    let record = cli_key_record(&target, node)?;
    let binding = RotatedAccountBinding::from_key_record(target, record.as_ref());
    if let Some(wp) = wallet_path
        && (binding.generation > 0 || binding.active_scheme != xcr_sdk::ACCOUNT_SCHEME)
    {
        save_rotated_account_binding(wp, &binding)?;
    }
    Ok(binding)
}

/// `account`'s key record as the node holds it: `None` if its key never changed.
pub fn cli_key_record(account: &Address, node: SocketAddr) -> io::Result<Option<KeyRecord>> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetKeyRecord { account: *account },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::KeyRecordInfo { record, .. } => Ok(record),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a key record query: {other:?}"),
        )),
    }
}

fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected reply to a status query: {other:?}"),
        )),
    }
}

/// Hands `account` (by default the account `current` was made for or bound to) from the active
/// key of `current` to the default key of `new`. Persists the resulting [`RotatedAccountBinding`]
/// beside `new` when accepted so `new` is immediately spendable (`[S5-E5]`).
pub fn cli_change_account_key(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_change_account_key_with_scheme(current, new, account, xcr_sdk::ACCOUNT_SCHEME, node)
}

/// Suite-agile key rotation handing `account` from `current`'s active key (detected from on-chain
/// `KeyRecord`) to `new`'s key under `new_scheme` (including NIST Level-5 post-lattice
/// `SignatureScheme::SlhDsa256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, or `Hybrid65`; `[S5-E5]`).
///
/// On `ContractReceipt { accepted: true, .. }`, persists `<new>.accountbinding` so `new` can
/// immediately query balances and sign spends for `account` under `new_scheme`.
pub fn cli_change_account_key_with_scheme(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    new_scheme: SignatureScheme,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let current_seed = load_wallet_seed_zeroizing(current)?;
    let new_master = load_master_seed_zeroizing(new)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let account = account
        .or_else(|| load_any_rotated_account_binding(current.path()).map(|b| b.account_address))
        .unwrap_or_else(|| xcr_sdk::account_keypair(current_seed.as_bytes()).address());
    let record = cli_key_record(&account, node)?;
    let current_scheme = record
        .as_ref()
        .map_or(xcr_sdk::ACCOUNT_SCHEME, |r| r.active_pubkey.scheme);
    let epoch = node_epoch(node)?;
    let cert_res = plan_key_change_with_scheme(
        &cli_chain(),
        &account,
        record.as_ref(),
        current_seed.as_bytes(),
        current_scheme,
        &new_seed,
        new_scheme,
        epoch,
    );
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: new_scheme,
            generation: cert.generation,
        };
        save_rotated_account_binding(new.path(), &binding)?;
    }
    Ok(resp)
}

/// Post-lattice emergency / century migration rotating `account` directly from its active scheme
/// to NIST Level-5 pure hash-based **`SLH-DSA-256s` (`0x07`)** (`[S5-E5]`).
///
/// Persists `<new>.accountbinding` when accepted so `new` is immediately spendable under `0x07`.
pub fn cli_rotate_account_to_slh_dsa_256s(
    current: &WalletFile,
    new: &WalletFile,
    account: Option<Address>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let current_seed = load_wallet_seed_zeroizing(current)?;
    let new_master = load_master_seed_zeroizing(new)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let account = account
        .or_else(|| load_any_rotated_account_binding(current.path()).map(|b| b.account_address))
        .unwrap_or_else(|| xcr_sdk::account_keypair(current_seed.as_bytes()).address());
    let record = cli_key_record(&account, node)?;
    let epoch = node_epoch(node)?;
    let cert_res = plan_post_lattice_migration(
        &cli_chain(),
        &account,
        record.as_ref(),
        current_seed.as_bytes(),
        &new_seed,
        epoch,
    );
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: cert.generation,
        };
        save_rotated_account_binding(new.path(), &binding)?;
    }
    Ok(resp)
}

/// Rotates an account (including `--escape-only` accounts, resolving `[S5-E5]`'s lockout!) using
/// the hash-based FORS escape key derived from `escape_wallet` (auto-matching both `FORS-SHA256`
/// and century-hardened `FORS-SHAKE256` against the on-chain `KeyRecord::escape_root`) to
/// `new_wallet` under `new_scheme` (e.g. `SignatureScheme::SlhDsa256s`).
///
/// Persists `<new_wallet>.accountbinding` when accepted so `new_wallet` is immediately spendable.
pub fn cli_rotate_account_with_escape_key(
    escape_wallet: &WalletFile,
    new_wallet: &WalletFile,
    account: Option<Address>,
    new_scheme: SignatureScheme,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let escape_seed = load_wallet_seed_zeroizing(escape_wallet)?;
    let new_master = load_master_seed_zeroizing(new_wallet)?;
    let mut new_seed = cli_keys_seed(new_master.as_bytes());
    let account = account
        .or_else(|| {
            load_any_rotated_account_binding(escape_wallet.path()).map(|b| b.account_address)
        })
        .unwrap_or_else(|| xcr_sdk::account_keypair(escape_seed.as_bytes()).address());
    let Some(record) = cli_key_record(&account, node)? else {
        xcr_sdk::wipe_bytes(&mut new_seed);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account has no on-chain KeyRecord / escape key registered",
        ));
    };
    let Some(expected_root) = record.escape_root else {
        xcr_sdk::wipe_bytes(&mut new_seed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this account has no registered escape key",
        ));
    };
    let mut escape_kp = {
        let shake = escape_keypair_shake256(escape_seed.as_bytes());
        if shake.public_key().root == expected_root {
            shake
        } else {
            let sha256 = escape_keypair(escape_seed.as_bytes());
            if sha256.public_key().root == expected_root {
                sha256
            } else {
                xcr_sdk::wipe_bytes(&mut new_seed);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "escape_wallet's FORS-SHAKE256 and FORS-SHA256 escape roots do not match the account's registered escape_root",
                ));
            }
        }
    };
    let epoch = node_epoch(node)?;
    let cert_res = plan_escape_key_change(
        &cli_chain(),
        &account,
        &record,
        &mut escape_kp,
        &new_seed,
        new_scheme,
        epoch,
    );
    xcr_sdk::wipe_bytes(&mut new_seed);
    let cert = cert_res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        let binding = RotatedAccountBinding {
            account_address: account,
            active_scheme: new_scheme,
            generation: cert.generation,
        };
        save_rotated_account_binding(new_wallet.path(), &binding)?;
    }
    Ok(resp)
}

/// Registers the FORS-SHA256 escape key derived from `wallet`'s seed for its own account, paying
/// the base fee. With `escape_signed_only`, the account accepts key changes signed by its escape
/// key only (rotatable via [`cli_rotate_account_with_escape_key`]).
pub fn cli_register_escape_key(
    wallet: &WalletFile,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet)?;
    let account = xcr_sdk::account_keypair(seed.as_bytes()).address();
    let record = cli_key_record(&account, node)?;
    let reg = plan_escape_registration(
        &cli_chain(),
        seed.as_bytes(),
        record.as_ref(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
            tx_id: reg.tx_id,
            account: reg.account,
            pubkey: reg.pubkey,
            escape_root: reg.escape_root,
            fee: reg.fee,
            escape_signed_only: reg.escape_signed_only,
            sig: reg.sig,
        }),
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Registers the century-hardened **`FORS-SHAKE256-32x8`** escape key derived from `wallet`'s
/// seed (immune to a Year-150 SHA-256 break; `[S5-E5]`).
pub fn cli_register_escape_key_shake256(
    wallet: &WalletFile,
    escape_signed_only: bool,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet)?;
    let account = xcr_sdk::account_keypair(seed.as_bytes()).address();
    let record = cli_key_record(&account, node)?;
    let reg = plan_escape_registration_shake256(
        &cli_chain(),
        seed.as_bytes(),
        record.as_ref(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
            tx_id: reg.tx_id,
            account: reg.account,
            pubkey: reg.pubkey,
            escape_root: reg.escape_root,
            fee: reg.fee,
            escape_signed_only: reg.escape_signed_only,
            sig: reg.sig,
        }),
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by NIST Level-5 `SLH-DSA-256s`
/// (`0x07`) escape keys derived from `member_wallets` (`[S5-E5]`).
pub fn cli_plan_multisig_escape_policy_slh_dsa_256s(
    account: Address,
    escape_threshold: u8,
    member_wallets: &[&WalletFile],
    escape_signed_only: bool,
) -> io::Result<MultisigEscapePolicy> {
    let seeds: Vec<xcr_sdk::ZeroizingSeed> = member_wallets
        .iter()
        .map(|w| load_wallet_seed_zeroizing(*w))
        .collect::<io::Result<Vec<_>>>()?;
    let raw: Vec<[u8; 32]> = seeds.iter().map(|s| *s.as_bytes()).collect();
    let res = plan_multisig_escape_policy_slh_dsa_256s(
        account,
        escape_threshold,
        &raw,
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    drop(seeds);
    res
}

/// Builds a `threshold`-of-`n` [`MultisigEscapePolicy`] backed by century-hardened
/// `FORS-SHAKE256-32x8` escape roots derived from `member_wallets` (`[S5-E5]`).
pub fn cli_plan_multisig_escape_policy_fors_shake256(
    account: Address,
    escape_threshold: u8,
    member_wallets: &[&WalletFile],
    escape_signed_only: bool,
) -> io::Result<MultisigEscapePolicy> {
    let seeds: Vec<xcr_sdk::ZeroizingSeed> = member_wallets
        .iter()
        .map(|w| load_wallet_seed_zeroizing(*w))
        .collect::<io::Result<Vec<_>>>()?;
    let raw: Vec<[u8; 32]> = seeds.iter().map(|s| *s.as_bytes()).collect();
    let res = plan_multisig_escape_policy_fors_shake256(
        account,
        escape_threshold,
        &raw,
        escape_signed_only,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
    drop(seeds);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::{DEFAULT_ACCOUNT_DAILY_LIMIT, Hash32};

    #[test]
    fn slh_dsa_256s_rotation_escape_only_rotation_and_immediate_spend_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_key_change_slh_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let old_wallet = WalletFile::new(dir.join("old.wallet"));
        let new_wallet = WalletFile::new(dir.join("new.wallet"));
        let esc_wallet = WalletFile::new(dir.join("esc.wallet"));
        let old_master = [0x21; 32];
        let new_master = [0x22; 32];
        let esc_master = [0x23; 32];
        crate::save_wallet_seed(&old_wallet, &old_master).unwrap();
        crate::save_wallet_seed(&new_wallet, &new_master).unwrap();
        crate::save_wallet_seed(&esc_wallet, &esc_master).unwrap();

        let old_keys = cli_keys_seed(&old_master);
        let new_keys = cli_keys_seed(&new_master);
        let esc_keys = cli_keys_seed(&esc_master);
        let old_addr = xcr_sdk::account_keypair(&old_keys).address();
        let esc_addr = xcr_sdk::account_keypair(&esc_keys).address();
        let expected_slh_pk = xcr_sdk::slh_dsa_256s_account_keypair(&new_keys).public_key();
        let esc_shake_root = escape_keypair_shake256(&esc_keys).public_key().root;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc501, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let esc_record = KeyRecord {
            active_pubkey: xcr_sdk::account_keypair(&esc_keys).public_key(),
            generation: 0,
            escape_root: Some(esc_shake_root),
            escape_signed_only: true,
        };
        let srv = std::thread::spawn(move || {
            let mut saw_slh_spend_sig = false;
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(100),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetKeyRecord { account } => NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: (account == esc_addr).then_some(esc_record),
                    },
                    NodeRpcRequest::RotateAccountKey(wire) => {
                        assert_eq!(wire.new_pubkey.scheme, SignatureScheme::SlhDsa256s);
                        assert_eq!(wire.new_pubkey, expected_slh_pk);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: Hash32::from_bytes([0xaa; 32]),
                            amount: Amount::ZERO,
                            new_state_root: Hash32::from_bytes([0x22; 32]),
                            message: "rotated to SLH-DSA-256s".into(),
                        }
                    }
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, old_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(500).unwrap(),
                            nonce: 3,
                            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        xcr_sdk::verify_agile_account_message(
                            &expected_slh_pk,
                            tx.id.as_bytes(),
                            &tx.signature_bytes,
                        )
                        .expect("rotated SLH-DSA-256s spend signature must verify");
                        saw_slh_spend_sig = true;
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 40,
                            fee_worker: Amount::from_bits(5),
                            fee_burned: Amount::from_bits(1),
                            new_state_root: Hash32::from_bytes([0x33; 32]),
                            message: "accepted".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
            saw_slh_spend_sig
        });

        // 1. Rotate `old_wallet` -> `new_wallet` under `SLH-DSA-256s` (`0x07`).
        let rot =
            cli_rotate_account_to_slh_dsa_256s(&old_wallet, &new_wallet, None, node_addr).unwrap();
        assert!(matches!(
            rot,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        let saved_binding = load_any_rotated_account_binding(new_wallet.path()).unwrap();
        assert_eq!(saved_binding.account_address, old_addr);
        assert_eq!(saved_binding.active_scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(saved_binding.generation, 1);

        // 2. Immediately spend from `new_wallet` (auto-loads `.accountbinding`, targets `old_addr`,
        //    and signs with `SLH-DSA-256s`!).
        let recipient_uri = xcr_sdk::stealth_keypair(&[0x79; 32])
            .meta_address()
            .to_uri();
        let paid = crate::cli_send_compact_fast_payment_with_memo(
            &new_wallet,
            recipient_uri.as_bytes(),
            Amount::from_bits(50_000),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            "post-lattice spend",
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            paid,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        // 3. Escape-only account (`escape_signed_only == true`, FORS-SHAKE256) rotates cleanly to
        //    `SLH-DSA-256s` via `cli_rotate_account_with_escape_key`!
        let esc_rot = cli_rotate_account_with_escape_key(
            &esc_wallet,
            &new_wallet,
            None,
            SignatureScheme::SlhDsa256s,
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            esc_rot,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        stop.store(true, Ordering::Relaxed);
        assert!(srv.join().unwrap(), "expected verified SLH-DSA-256s spend");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
