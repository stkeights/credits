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

//! Account key upgrades & FORS escape keys (`xcr_wallet::key_change` + `xcr_sdk::key_rotation`):
//! view the active post-quantum signing suite (`ML-DSA-65`, `ML-DSA-87`, or `SLH-DSA-256s`),
//! register a durable write-before-sign FORS escape key with mandatory `XCRPOP01` PoP, and
//! rotate the account key to a new recovery phrase and post-quantum suite.

use std::time::Duration;

use xcr_crypto::SignatureScheme;
use xcr_p2p::{
    EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse, rpc_call,
};
use xcr_primitives::{Amount, EpochId, MIN_BASE_FEE_BITS};
use xcr_sdk::key_rotation::{
    escape_keypair, escape_keypair_shake256, escape_root_register_digest_for,
    plan_escape_root_pop_durable, plan_key_change_with_scheme,
};
use xcr_sdk::{
    FileForsLeafStore, MAX_FORS_USES, RotatedAccountBinding, UnlockedSeed, ZeroizingSeed,
    decode_mnemonic_24,
};
use xcr_state_transition::key_rotation::encode_escape_reg_sig_with_pop;
use xcr_wallet::key_change::{
    account_binding_path_for_network, active_account_for_wallet_on_network, cli_key_record,
    reconciled_onchain_fors_min_uses,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(12);

use super::Worker;
use super::shared::{mutate, network_error, read, receipt};

/// Post-quantum signing scheme target for an account key upgrade.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyUpgradeScheme {
    #[default]
    HybridMlDsa65,
    HybridMlDsa87,
    SlhDsa256s,
}

impl KeyUpgradeScheme {
    pub const ALL: [Self; 3] = [Self::HybridMlDsa65, Self::HybridMlDsa87, Self::SlhDsa256s];

    pub fn label(self) -> &'static str {
        match self {
            Self::HybridMlDsa65 => "Hybrid (ML-DSA-65)",
            Self::HybridMlDsa87 => "High-Security (ML-DSA-87)",
            Self::SlhDsa256s => "Hash-Only (SLH-DSA-256s)",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            Self::HybridMlDsa65 => "Default post-quantum hybrid signing key.",
            Self::HybridMlDsa87 => "Higher-margin lattice + curve hybrid signing key.",
            Self::SlhDsa256s => "Pure hash-based Level-5 signing key (no lattice assumptions).",
        }
    }

    pub fn to_scheme(self) -> SignatureScheme {
        match self {
            Self::HybridMlDsa65 => SignatureScheme::HybridSchnorr25519MlDsa65,
            Self::HybridMlDsa87 => SignatureScheme::HybridMlDsa87,
            Self::SlhDsa256s => SignatureScheme::SlhDsa256s,
        }
    }
}

/// Human-friendly label for a [`SignatureScheme`].
pub fn scheme_label(scheme: SignatureScheme) -> String {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => String::from("Hybrid (ML-DSA-65)"),
        SignatureScheme::HybridMlDsa87 => String::from("High-Security Hybrid (ML-DSA-87)"),
        SignatureScheme::SlhDsa256s => String::from("Hash-Only (SLH-DSA-256s)"),
        SignatureScheme::SlhDsa => String::from("Hash-Only (SLH-DSA)"),
        other => format!("{other:?}"),
    }
}

/// Snapshot view of the account's active post-quantum signing key and FORS escape key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyUpgradeView {
    pub synced: bool,
    pub active_scheme: String,
    pub generation: u32,
    pub has_escape_key: bool,
    pub escape_signed_only: bool,
    pub escape_root_short: Option<String>,
    pub escape_uses_remaining: Option<u32>,
}

/// Commands for Account Keys & Upgrade. Every state-changing command is Review-gated.
#[derive(Clone)]
pub enum KeyUpgradeCommand {
    Refresh,
    RegisterEscapeKey {
        shake256: bool,
        escape_signed_only: bool,
    },
    RotateKey {
        new_recovery_words: String,
        scheme: KeyUpgradeScheme,
    },
}

impl std::fmt::Debug for KeyUpgradeCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refresh => f.write_str("Refresh"),
            Self::RegisterEscapeKey {
                shake256,
                escape_signed_only,
            } => f
                .debug_struct("RegisterEscapeKey")
                .field("shake256", shake256)
                .field("escape_signed_only", escape_signed_only)
                .finish(),
            Self::RotateKey { scheme, .. } => f
                .debug_struct("RotateKey")
                .field("scheme", scheme)
                .field("new_recovery_words", &"<redacted>")
                .finish(),
        }
    }
}

impl KeyUpgradeCommand {
    pub(super) fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh => Some("Checking account keys…"),
            Self::RegisterEscapeKey { .. } => Some("Registering escape key…"),
            Self::RotateKey { .. } => Some("Upgrading account key…"),
        }
    }
}

impl Worker {
    fn fors_dir(&self) -> std::path::PathBuf {
        let snap = read(&self.state);
        self.paths.data().join(format!(
            "fors-leaves-{}-{}",
            snap.address.short_hex(),
            snap.network.tag()
        ))
    }

    fn query_node_epoch(&self, ep: std::net::SocketAddr) -> Result<EpochId, String> {
        match rpc_call(ep, &NodeRpcRequest::GetStatus, RPC_TIMEOUT) {
            Ok(NodeRpcResponse::Status { epoch, .. }) => Ok(epoch),
            Ok(NodeRpcResponse::Error(e)) => Err(e),
            Ok(other) => Err(format!("Unexpected reply from node: {other:?}")),
            Err(e) => Err(network_error(&e)),
        }
    }

    pub(super) fn handle_key_upgrade(&self, cmd: KeyUpgradeCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let snap = read(&self.state);
        let pin_wallet = self.handle_pin_wallet_path();
        let (account, mut account_kp, _) =
            active_account_for_wallet_on_network(Some(&pin_wallet), &seed, snap.network.profile());
        match cmd {
            KeyUpgradeCommand::Refresh => match cli_key_record(&account, ep) {
                Ok(record) => {
                    let active_scheme = record
                        .as_ref()
                        .map_or(account_kp.public_key().scheme, |r| r.active_pubkey.scheme);
                    let generation = record.as_ref().map_or(0, |r| r.generation);
                    let escape_root = record.as_ref().and_then(|r| r.escape_root);
                    let escape_signed_only = record.as_ref().is_some_and(|r| r.escape_signed_only);
                    let uses_rem = escape_root.map(|root| {
                        let min_used = reconciled_onchain_fors_min_uses(record.as_ref(), &root);
                        let local_used = FileForsLeafStore::open(self.fors_dir())
                            .ok()
                            .and_then(|s| s.used_signatures(&root).ok())
                            .unwrap_or(min_used);
                        MAX_FORS_USES.saturating_sub(local_used.max(min_used))
                    });
                    mutate(&self.state, |st| {
                        st.key_upgrade.synced = true;
                        st.key_upgrade.active_scheme = scheme_label(active_scheme);
                        st.key_upgrade.generation = generation;
                        st.key_upgrade.has_escape_key = escape_root.is_some();
                        st.key_upgrade.escape_signed_only = escape_signed_only;
                        st.key_upgrade.escape_root_short =
                            escape_root.map(|r| r.to_hex().chars().take(16).collect());
                        st.key_upgrade.escape_uses_remaining = uses_rem;
                    });
                }
                Err(e) => self.fail(network_error(&e)),
            },
            KeyUpgradeCommand::RegisterEscapeKey {
                shake256,
                escape_signed_only,
            } => {
                let record = match cli_key_record(&account, ep) {
                    Ok(r) => r,
                    Err(e) => return self.fail(network_error(&e)),
                };
                if record.as_ref().is_some_and(|r| r.escape_root.is_some()) {
                    return self.fail("This account already has an escape key registered.");
                }
                let mut escape_kp = if shake256 {
                    escape_keypair_shake256(&seed)
                } else {
                    escape_keypair(&seed)
                };
                let escape_root = escape_kp.public_key().root;
                let chain = self.chain();

                // Durable write-before-sign FORS counter reservation BEFORE emitting PoP signature.
                let mut fors_store = match FileForsLeafStore::open(self.fors_dir()) {
                    Ok(s) => s,
                    Err(e) => return self.fail(format!("Couldn't open escape key store: {e}")),
                };
                if let Err(e) = fors_store.used_signatures(&escape_root) {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        if let Err(reg_err) = fors_store.register_new_key(&escape_root) {
                            return self.fail(format!(
                                "Couldn't initialize escape key counter: {reg_err}"
                            ));
                        }
                    } else {
                        return self.fail(format!("Couldn't read escape key counter: {e}"));
                    }
                }
                let pop_bytes = match plan_escape_root_pop_durable(
                    &chain,
                    &account,
                    &mut escape_kp,
                    &mut fors_store,
                ) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("Escape key proof failed: {e}")),
                };
                let pubkey = account_kp.public_key();
                let reg_fee = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(24));
                let tx_id = escape_root_register_digest_for(
                    &chain,
                    &account,
                    &pubkey,
                    &escape_root,
                    reg_fee,
                    escape_signed_only,
                );
                let account_sig = xcr_sdk::sign_self_contained(&mut account_kp, tx_id.as_bytes());
                let Some(sig) = encode_escape_reg_sig_with_pop(&account_sig, &pop_bytes) else {
                    return self.fail("Escape key proof envelope exceeded size limit.");
                };
                let req = NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
                    tx_id,
                    account,
                    pubkey,
                    escape_root,
                    fee: reg_fee,
                    escape_signed_only,
                    sig,
                });
                match receipt(rpc_call(ep, &req, RPC_TIMEOUT)) {
                    Ok(_) => {
                        self.handle_key_upgrade(KeyUpgradeCommand::Refresh);
                        self.ok("FORS escape key registered for this account.");
                    }
                    Err(e) => self.fail(format!("Escape key registration failed: {e}")),
                }
            }
            KeyUpgradeCommand::RotateKey {
                new_recovery_words,
                scheme,
            } => {
                let new_master = match decode_mnemonic_24(&new_recovery_words) {
                    Ok(m) => ZeroizingSeed::new(m),
                    Err(e) => {
                        return self.fail(format!(
                            "Enter a valid 24-word recovery phrase for the new key: {e}"
                        ));
                    }
                };
                let new_unlocked = UnlockedSeed::new(
                    ZeroizingSeed::new(*new_master.as_bytes()),
                    snap.network.profile(),
                );
                drop(new_master);

                let record = match cli_key_record(&account, ep) {
                    Ok(r) => r,
                    Err(e) => return self.fail(network_error(&e)),
                };
                let current_scheme = record
                    .as_ref()
                    .map_or(account_kp.public_key().scheme, |r| r.active_pubkey.scheme);
                let current_step = match self.query_node_epoch(ep) {
                    Ok(e) => e,
                    Err(e) => return self.fail(e),
                };
                let target_scheme = scheme.to_scheme();
                let cert = match plan_key_change_with_scheme(
                    &self.chain(),
                    &account,
                    record.as_ref(),
                    &seed,
                    current_scheme,
                    new_unlocked.as_bytes(),
                    target_scheme,
                    current_step,
                ) {
                    Ok(c) => c,
                    Err(e) => return self.fail(e),
                };
                let req = NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert));
                match receipt(rpc_call(ep, &req, RPC_TIMEOUT)) {
                    Ok(_) => {
                        let binding = RotatedAccountBinding {
                            account_address: account,
                            active_scheme: target_scheme,
                            generation: cert.generation,
                        };
                        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
                            account_address: binding.account_address,
                            active_scheme: binding.active_scheme,
                            generation: binding.generation,
                        };
                        if let Some(encoded) =
                            xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec)
                        {
                            let bp = account_binding_path_for_network(
                                &pin_wallet,
                                snap.network.profile(),
                            );
                            let _ = xcr_secrets::owner_only::write_owner_only_file(&bp, &encoded);
                        }
                        self.handle_key_upgrade(KeyUpgradeCommand::Refresh);
                        self.ok(format!(
                            "Account key rotated to {} (generation {}). Restore the new 24-word phrase to sign future spends.",
                            scheme.label(),
                            cert.generation
                        ));
                    }
                    Err(e) => self.fail(format!("Key rotation failed: {e}")),
                }
            }
        }
    }
}
