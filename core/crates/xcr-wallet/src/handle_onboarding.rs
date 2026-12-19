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

//! Pending `@handle.xcr` auto-claim, zero-balance fee sponsorship vouchers, and post-quantum
//! `ML-KEM-768` device pairing wallet helpers (`IFR-06`, `IFR-21`).

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_crypto::{PublicKey, zeroize_bytes};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    DevicePairingReceiver, approve_device_pairing, covered_fee_digest, normalize_xcr_handle,
    registration_fee_for_handle, sign_covered_fee, verify_address_sig,
};

use crate::handles::{cli_register_handle, cli_resolve_onchain_handle};
use crate::transfers::cli_get_balance;
use crate::wallet_file::{
    WalletFile, cli_chain, load_master_seed, load_wallet_seed, save_wallet_seed,
};

/// Returns the `<wallet>.pending_handle` sidecar path beside `wallet_path`.
pub fn pending_handle_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".pending_handle");
    PathBuf::from(name)
}

/// Normalizes `raw_handle` via [`normalize_xcr_handle`] and persists it owner-only in
/// `<wallet>.pending_handle` so the wallet automatically claims it as soon as its `Account`
/// receives funds. Returns the normalized handle name (e.g. `"alice"`).
pub fn save_pending_handle(wallet_path: &Path, raw_handle: &str) -> io::Result<String> {
    let norm = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid @handle `{}` (expected 3..=24 chars of [a-z0-9_-])",
                raw_handle.trim()
            ),
        )
    })?;
    xcr_sdk::owner_only::write_owner_only_file(
        &pending_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )?;
    Ok(norm)
}

/// Reads the normalized pending handle stored in `<wallet>.pending_handle`, or `None` if no
/// handle is waiting to be claimed.
pub fn load_pending_handle(wallet_path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(pending_handle_path(wallet_path)) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let norm = normalize_xcr_handle(trimmed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed handle stored in <wallet>.pending_handle",
                )
            })?;
            Ok(Some(norm))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removes `<wallet>.pending_handle` if present.
pub fn clear_pending_handle(wallet_path: &Path) -> io::Result<()> {
    match fs::remove_file(pending_handle_path(wallet_path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Checks whether `<wallet>.pending_handle` can now be claimed on `node_addr`:
/// - If no pending handle exists, returns `Ok(None)`.
/// - If the handle is already owned on-chain by this wallet, clears `<wallet>.pending_handle` and
///   returns `Ok(None)`.
/// - If the wallet's `Account` balance covers `registration_fee_for_handle(&norm) + MIN_BASE_FEE_BITS`,
///   registers the handle via [`cli_register_handle`] and clears `<wallet>.pending_handle` when
///   accepted.
pub fn cli_try_auto_claim_pending_handle(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<Option<(String, NodeRpcResponse)>> {
    let Some(norm) = load_pending_handle(wallet_path.path())? else {
        return Ok(None);
    };
    let seed = load_wallet_seed(wallet_path)?;
    let my_address = xcr_sdk::account_keypair(&seed).address();

    if let NodeRpcResponse::HandleResolution {
        found: true, owner, ..
    } = cli_resolve_onchain_handle(&norm, node_addr)?
    {
        if owner == my_address {
            clear_pending_handle(wallet_path.path())?;
        }
        return Ok(None);
    }

    let (_, acct_resp) = cli_get_balance(wallet_path, node_addr)?;
    let NodeRpcResponse::AccountInfo {
        found: true,
        balance,
        ..
    } = acct_resp
    else {
        return Ok(None);
    };

    let required_bits = registration_fee_for_handle(&norm)
        .bits()
        .saturating_add(MIN_BASE_FEE_BITS);
    if balance.bits() < required_bits {
        return Ok(None);
    }

    let (formatted, resp) = cli_register_handle(wallet_path, &norm, node_addr)?;
    if matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ) {
        clear_pending_handle(wallet_path.path())?;
    }
    Ok(Some((formatted, resp)))
}

/// Signed third-party `fee_sponsorship` voucher covering up to `max_fee` for `sponsored_tx_id`
/// until `expires_unix`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsoredFeeVoucher {
    pub sponsor: Address,
    pub sponsor_pubkey: PublicKey,
    pub sponsored_tx_id: Hash32,
    pub max_fee: Amount,
    pub expires_unix: u64,
    pub signature_bytes: Vec<u8>,
}

impl SponsoredFeeVoucher {
    /// Converts this voucher into the `(sponsor, sponsor_pubkey, signature_bytes)` tuple carried
    /// on sponsored `NodeRpcRequest` transactions.
    pub fn to_sponsor_tuple(&self) -> (Address, PublicKey, Vec<u8>) {
        (
            self.sponsor,
            self.sponsor_pubkey,
            self.signature_bytes.clone(),
        )
    }
}

/// Verifies a self-contained `sign_covered_fee` signature over `covered_fee_digest(chain, sponsored_tx_id, max_fee)`.
pub fn verify_covered_fee(
    chain: &ChainDomain,
    sponsor: &Address,
    sponsor_pubkey: &PublicKey,
    sponsored_tx_id: &Hash32,
    max_fee: Amount,
    signature_bytes: &[u8],
) -> bool {
    if max_fee.is_zero() {
        return false;
    }
    let digest = covered_fee_digest(chain, sponsored_tx_id, max_fee);
    verify_address_sig(sponsor_pubkey, sponsor, &digest, signature_bytes)
}

/// Signs a [`SponsoredFeeVoucher`] with `sponsor_seed` on the active [`cli_chain`].
pub fn cli_issue_fee_sponsorship_with_seed(
    sponsor_seed: &[u8; 32],
    sponsored_tx_id: Hash32,
    max_fee: Amount,
    expires_unix: u64,
) -> io::Result<SponsoredFeeVoucher> {
    if max_fee.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored max_fee must be greater than zero",
        ));
    }
    if expires_unix == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sponsored fee voucher expires_unix must be non-zero",
        ));
    }
    let (sponsor, sponsor_pubkey, signature_bytes) =
        sign_covered_fee(&cli_chain(), sponsor_seed, &sponsored_tx_id, max_fee);
    Ok(SponsoredFeeVoucher {
        sponsor,
        sponsor_pubkey,
        sponsored_tx_id,
        max_fee,
        expires_unix,
        signature_bytes,
    })
}

/// Issues a signed [`SponsoredFeeVoucher`] from `sponsor_wallet` covering `max_fee` for
/// `sponsored_tx_id` until `expires_unix`.
pub fn cli_issue_fee_sponsorship(
    sponsor_wallet: &WalletFile,
    sponsored_tx_id: Hash32,
    max_fee: Amount,
    expires_unix: u64,
) -> io::Result<SponsoredFeeVoucher> {
    let mut seed = load_wallet_seed(sponsor_wallet)?;
    let res = cli_issue_fee_sponsorship_with_seed(&seed, sponsored_tx_id, max_fee, expires_unix);
    zeroize_bytes(&mut seed);
    res
}

/// Verifies that `voucher` has not expired at `now_unix` and carries a valid hybrid signature by
/// `voucher.sponsor` over `covered_fee_digest(&cli_chain(), &voucher.sponsored_tx_id, voucher.max_fee)`.
pub fn verify_fee_sponsorship(voucher: &SponsoredFeeVoucher, now_unix: u64) -> bool {
    if voucher.max_fee.is_zero() || voucher.expires_unix == 0 || now_unix > voucher.expires_unix {
        return false;
    }
    verify_covered_fee(
        &cli_chain(),
        &voucher.sponsor,
        &voucher.sponsor_pubkey,
        &voucher.sponsored_tx_id,
        voucher.max_fee,
        &voucher.signature_bytes,
    )
}

/// Approves an `xcrpair1:...` post-quantum `ML-KEM-768` device pairing request using
/// `source_wallet`'s master seed after verifying `expected_six_words` in constant time.
pub fn cli_approve_device_pairing(
    source_wallet: &WalletFile,
    request_uri: &str,
    expected_six_words: &str,
    handle_hint: Option<&str>,
) -> io::Result<String> {
    let mut master = load_master_seed(source_wallet)?;
    let res = approve_device_pairing(request_uri, expected_six_words, &master, handle_hint)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e));
    zeroize_bytes(&mut master);
    res
}

/// Completes an `xcrpaired1:...` post-quantum `ML-KEM-768` device pairing bundle on the new device,
/// writing the recovered master seed into `target_wallet` (sealed under `target_wallet`'s
/// passphrase if given, and never overwriting an existing wallet file) and returning any optional
/// `@handle.xcr` hint.
pub fn cli_complete_device_pairing_into_wallet(
    receiver: &DevicePairingReceiver,
    bundle_uri: &str,
    target_wallet: &WalletFile,
) -> io::Result<Option<String>> {
    let (mut master_seed, handle_hint) = receiver
        .complete(bundle_uri)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let save_res = save_wallet_seed(target_wallet, &master_seed);
    zeroize_bytes(&mut master_seed);
    save_res?;
    Ok(handle_hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};

    #[test]
    fn pending_handle_auto_claim_waits_for_funds_and_clears_on_acceptance() {
        let dir = std::env::temp_dir().join(format!("xcr-pending-hdl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet = WalletFile::new(dir.join("new_user.wallet"));
        save_wallet_seed(&wallet, &[0x52; 32]).unwrap();

        assert!(save_pending_handle(wallet.path(), "ab").is_err());
        let norm = save_pending_handle(wallet.path(), "@Alice.XCR").unwrap();
        assert_eq!(norm, "alice");
        assert_eq!(
            load_pending_handle(wallet.path()).unwrap().as_deref(),
            Some("alice")
        );

        let live_balance_bits = Arc::new(AtomicU64::new(0));
        let bal_srv = Arc::clone(&live_balance_bits);
        let mut node = DatagramEndpoint::bind_loopback(0xa401, Duration::from_millis(300)).unwrap();
        let node_addr = node.local_addr();

        let srv = thread::spawn(move || {
            let mut registered = false;
            while !registered {
                let Ok((src, pkt)) = node.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { .. } => NodeRpcResponse::HandleResolution {
                        found: false,
                        normalized_name: "alice".to_owned(),
                        owner: Address([0; 32]),
                        stealth_uri: String::new(),
                        owner_since_epoch: 0,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_bits(u128::from(bal_srv.load(Ordering::SeqCst))),
                        nonce: 0,
                        daily_limit: Amount::from_credits(250).unwrap(),
                    },
                    NodeRpcRequest::RegisterOrTransferHandle {
                        is_transfer: false,
                        tx_id,
                        normalized_name,
                        fee,
                        ..
                    } => {
                        assert_eq!(normalized_name, "alice");
                        registered = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: fee,
                            new_state_root: Hash32::from_bytes([0x88; 32]),
                            message: "handle registered".to_owned(),
                        }
                    }
                    other => panic!("unexpected RPC in pending handle test: {other:?}"),
                };
                node.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        // 1. Zero balance -> stays pending, no registration attempted:
        assert!(
            cli_try_auto_claim_pending_handle(&wallet, node_addr)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            load_pending_handle(wallet.path()).unwrap().as_deref(),
            Some("alice")
        );

        // 2. Fund Account with 1.000000 XCR (>= 0.10 XCR fee + MIN_BASE_FEE_BITS) -> auto-claims
        // and clears `<wallet>.pending_handle`:
        live_balance_bits.store(
            Amount::from_credits(1).unwrap().bits() as u64,
            Ordering::SeqCst,
        );
        let claimed = cli_try_auto_claim_pending_handle(&wallet, node_addr)
            .unwrap()
            .expect("expected auto-claim once funded");
        assert_eq!(claimed.0, "@alice.xcr");
        assert!(matches!(
            claimed.1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert!(load_pending_handle(wallet.path()).unwrap().is_none());

        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sponsored_fee_voucher_signs_verifies_and_enforces_expiry() {
        let dir = std::env::temp_dir().join(format!("xcr-fee-sponsor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sponsor_wallet = WalletFile::new(dir.join("sponsor.wallet"));
        save_wallet_seed(&sponsor_wallet, &[0x73; 32]).unwrap();

        let tx_id = Hash32::from_bytes([0xCC; 32]);
        let max_fee = Amount::from_bits(500);
        let voucher = cli_issue_fee_sponsorship(&sponsor_wallet, tx_id, max_fee, 2_000).unwrap();

        assert!(verify_fee_sponsorship(&voucher, 1_999));
        assert!(verify_fee_sponsorship(&voucher, 2_000));
        // Expired:
        assert!(!verify_fee_sponsorship(&voucher, 2_001));

        // Tampering with max_fee or sponsored_tx_id invalidates signature:
        let mut wrong_fee = voucher.clone();
        wrong_fee.max_fee = Amount::from_bits(501);
        assert!(!verify_fee_sponsorship(&wrong_fee, 1_500));

        let mut wrong_tx = voucher;
        wrong_tx.sponsored_tx_id = Hash32::from_bytes([0xCD; 32]);
        assert!(!verify_fee_sponsorship(&wrong_tx, 1_500));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_device_pairing_transfers_master_seed_into_new_wallet_file() {
        let dir = std::env::temp_dir().join(format!("xcr-wallet-pair-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let existing = WalletFile::new(dir.join("desktop.wallet"));
        let orig_master = [0x6B; 32];
        save_wallet_seed(&existing, &orig_master).unwrap();

        let phone_receiver = DevicePairingReceiver::new();
        let bundle = cli_approve_device_pairing(
            &existing,
            &phone_receiver.request_uri(),
            phone_receiver.verification_words(),
            Some("@sam.xcr"),
        )
        .unwrap();

        let phone_wallet = WalletFile::new(dir.join("phone.wallet"));
        let hint = cli_complete_device_pairing_into_wallet(&phone_receiver, &bundle, &phone_wallet)
            .unwrap();
        assert_eq!(hint.as_deref(), Some("@sam.xcr"));
        assert_eq!(load_master_seed(&phone_wallet).unwrap(), orig_master);

        let _ = fs::remove_dir_all(&dir);
    }
}
