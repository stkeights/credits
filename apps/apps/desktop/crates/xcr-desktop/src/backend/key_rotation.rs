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

//! Post-quantum account key rotation (`SLH-DSA-256s` / `ML-DSA-87`) and FORS escape key
//! registration backed by `xcr_sdk::key_rotation` and `xcr_wallet::key_change`.

use xcr_crypto::SignatureScheme;
use xcr_p2p::{EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, EpochId, MIN_BASE_FEE_BITS};
use xcr_sdk::key_rotation::{
    escape_keypair_shake256, escape_root_register_digest_for, plan_escape_root_pop_durable,
    plan_key_change_with_scheme, plan_post_lattice_migration,
};
use xcr_sdk::{FileForsLeafStore, MAX_FORS_USES, RotatedAccountBinding};
use xcr_state_transition::key_rotation::encode_escape_reg_sig_with_pop;
use xcr_wallet::key_change::{
    account_binding_path_for_network, active_account_for_wallet_on_network, cli_key_record,
    reconciled_onchain_fors_min_uses,
};

use super::snapshot::mutate_state;
use super::worker::{Worker, network_error, sentence};

/// Supported post-quantum rotation target schemes shown in the Desktop UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationTarget {
    HybridMlDsa87,
    SlhDsa256s,
}

impl RotationTarget {
    pub const fn scheme(self) -> SignatureScheme {
        match self {
            Self::HybridMlDsa87 => SignatureScheme::HybridMlDsa87,
            Self::SlhDsa256s => SignatureScheme::SlhDsa256s,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::HybridMlDsa87 => "Hybrid ML-DSA-87 (Level-5 lattice)",
            Self::SlhDsa256s => "SLH-DSA-256s (pure hash-based)",
        }
    }
}

/// Commands sent by the Post-Quantum Keys UI card.
#[derive(Debug)]
pub enum KeyRotationCommand {
    /// Refreshes the active scheme, generation, and FORS escape key status.
    Refresh,
    /// Rotates the active account key to `target` (review-gated).
    RotateTo { target: RotationTarget },
    /// Registers a century-hardened FORS-SHAKE256 escape key with proof of possession (review-gated).
    RegisterEscapeKey { escape_signed_only: bool },
}

/// Snapshot of the wallet's post-quantum key status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyRotationView {
    pub loaded: bool,
    pub active_scheme: String,
    pub generation: u32,
    pub escape_registered: bool,
    pub escape_signed_only: bool,
    pub escape_root_short: Option<String>,
    pub escape_uses_remaining: Option<u32>,
    pub last_error: Option<String>,
}

pub fn scheme_display_name(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => "Hybrid ML-DSA-65 + Schnorr (default)",
        SignatureScheme::HybridMlDsa87 => "Hybrid ML-DSA-87 (Level-5 lattice)",
        SignatureScheme::SlhDsa => "SLH-DSA (hash-based)",
        SignatureScheme::SlhDsa256s => "SLH-DSA-256s (Level-5 hash-based)",
        _ => "Post-quantum hybrid",
    }
}

fn save_binding(worker: &Worker<'_>, binding: &RotatedAccountBinding) -> std::io::Result<()> {
    let wallet_path = worker.handle_pin_wallet_path();
    let bp = account_binding_path_for_network(&wallet_path, worker.mode().network());
    let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
        account_address: binding.account_address,
        active_scheme: binding.active_scheme,
        generation: binding.generation,
    };
    let encoded =
        xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsupported signature scheme for account binding",
            )
        })?;
    xcr_secrets::owner_only::write_owner_only_file(&bp, &encoded)
}

impl Worker<'_> {
    pub(super) fn handle_key_rotation(&self, cmd: KeyRotationCommand) {
        let Some(seed) = self.seed() else {
            return;
        };
        let wallet_path = self.handle_pin_wallet_path();
        let net = self.mode().network();
        let (account, mut active_kp, binding_opt) =
            active_account_for_wallet_on_network(Some(&wallet_path), &seed, net);
        let endpoint = self.endpoint();
        let chain = self.chain();

        match cmd {
            KeyRotationCommand::Refresh => {
                let local_scheme = active_kp.public_key().scheme;
                let local_gen = binding_opt.map_or(0, |b| b.generation);
                let fors_dir = self.data().join(format!("fors-leaves-{}", self.net_tag()));
                match cli_key_record(&account, endpoint) {
                    Ok(record) => {
                        let scheme = record
                            .as_ref()
                            .map_or(local_scheme, |r| r.active_pubkey.scheme);
                        let generation = record.as_ref().map_or(local_gen, |r| r.generation);
                        let escape_root = record.as_ref().and_then(|r| r.escape_root);
                        let escape_only = record.as_ref().is_some_and(|r| r.escape_signed_only);
                        let remaining = escape_root.map(|root| {
                            let floor = reconciled_onchain_fors_min_uses(record.as_ref(), &root);
                            let local_used = FileForsLeafStore::open(&fors_dir)
                                .ok()
                                .and_then(|s| s.used_signatures(&root).ok())
                                .unwrap_or(0);
                            MAX_FORS_USES.saturating_sub(floor.max(local_used))
                        });
                        mutate_state(self.state(), |st| {
                            st.key_rotation = KeyRotationView {
                                loaded: true,
                                active_scheme: scheme_display_name(scheme).to_owned(),
                                generation,
                                escape_registered: escape_root.is_some(),
                                escape_signed_only: escape_only,
                                escape_root_short: escape_root
                                    .map(|r| format!("{}…", &r.to_hex()[..12])),
                                escape_uses_remaining: remaining,
                                last_error: None,
                            };
                        });
                    }
                    Err(e) => {
                        let err_msg = network_error(&e);
                        mutate_state(self.state(), |st| {
                            st.key_rotation.loaded = true;
                            st.key_rotation.active_scheme =
                                scheme_display_name(local_scheme).to_owned();
                            st.key_rotation.generation = local_gen;
                            st.key_rotation.last_error = Some(err_msg);
                        });
                    }
                }
            }
            KeyRotationCommand::RotateTo { target } => {
                let record = match cli_key_record(&account, endpoint) {
                    Ok(r) => r,
                    Err(e) => {
                        self.fail(network_error(&e));
                        return;
                    }
                };
                let current_scheme = record
                    .as_ref()
                    .map_or(active_kp.public_key().scheme, |r| r.active_pubkey.scheme);
                let new_scheme = target.scheme();
                if current_scheme == new_scheme {
                    self.fail(format!(
                        "This wallet already uses {}.",
                        scheme_display_name(new_scheme)
                    ));
                    return;
                }
                let epoch = match xcr_p2p::rpc_call(
                    endpoint,
                    &NodeRpcRequest::GetStatus,
                    std::time::Duration::from_secs(10),
                ) {
                    Ok(NodeRpcResponse::Status { epoch, .. }) => epoch,
                    Ok(NodeRpcResponse::Error(e)) => {
                        self.fail(sentence(&e));
                        return;
                    }
                    Ok(_) => EpochId(super::snapshot::read_state(self.state()).epoch),
                    Err(e) => {
                        self.fail(network_error(&e));
                        return;
                    }
                };
                let cert_res = if new_scheme == SignatureScheme::SlhDsa256s {
                    plan_post_lattice_migration(
                        &chain,
                        &account,
                        record.as_ref(),
                        &seed,
                        &seed,
                        epoch,
                    )
                } else {
                    plan_key_change_with_scheme(
                        &chain,
                        &account,
                        record.as_ref(),
                        &seed,
                        current_scheme,
                        &seed,
                        new_scheme,
                        epoch,
                    )
                };
                let cert = match cert_res {
                    Ok(c) => c,
                    Err(e) => {
                        self.fail(sentence(&e));
                        return;
                    }
                };
                match xcr_p2p::rpc_call(
                    endpoint,
                    &NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert)),
                    std::time::Duration::from_secs(20),
                ) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        let binding = RotatedAccountBinding {
                            account_address: account,
                            active_scheme: new_scheme,
                            generation: cert.generation,
                        };
                        if let Err(e) = save_binding(self, &binding) {
                            self.fail(format!(
                                "Key rotated on the network, but saving the local binding failed: {e}"
                            ));
                            return;
                        }
                        if let Some(new_kp) = xcr_sdk::account_keypair_for_scheme(&seed, new_scheme)
                        {
                            let pk = new_kp.public_key();
                            mutate_state(self.state(), |st| {
                                st.account_pubkey = Some(pk);
                                match self.mode() {
                                    super::snapshot::ActiveNetworkMode::PracticeTestnet => {
                                        st.practice_pubkey = Some(pk);
                                    }
                                    super::snapshot::ActiveNetworkMode::MainnetLiveOrStandby => {
                                        st.mainnet_pubkey = Some(pk);
                                    }
                                }
                            });
                        }
                        self.ok(format!(
                            "Account key rotated to {} (generation {}).",
                            scheme_display_name(new_scheme),
                            cert.generation
                        ));
                        self.handle_key_rotation(KeyRotationCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            KeyRotationCommand::RegisterEscapeKey { escape_signed_only } => {
                let record = match cli_key_record(&account, endpoint) {
                    Ok(r) => r,
                    Err(e) => {
                        self.fail(network_error(&e));
                        return;
                    }
                };
                if record.as_ref().is_some_and(|r| r.escape_root.is_some()) {
                    self.fail("This account already has a registered FORS escape key.");
                    return;
                }
                let mut escape_kp = escape_keypair_shake256(&seed);
                let escape_root = escape_kp.public_key().root;
                let fors_dir = self.data().join(format!("fors-leaves-{}", self.net_tag()));
                let mut fors_store = match FileForsLeafStore::open(&fors_dir) {
                    Ok(mut store) => {
                        if let Err(e) = store.used_signatures(&escape_root)
                            && e.kind() == std::io::ErrorKind::NotFound
                            && let Err(reg_err) = store.register_new_key(&escape_root)
                        {
                            self.fail(format!("Could not prepare FORS leaf guard: {reg_err}"));
                            return;
                        }
                        store
                    }
                    Err(e) => {
                        self.fail(format!("Could not open FORS leaf guard: {e}"));
                        return;
                    }
                };
                let pop_bytes = match plan_escape_root_pop_durable(
                    &chain,
                    &account,
                    &mut escape_kp,
                    &mut fors_store,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        self.fail(sentence(&e));
                        return;
                    }
                };
                let pubkey = active_kp.public_key();
                let fee = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(24));
                let tx_id = escape_root_register_digest_for(
                    &chain,
                    &account,
                    &pubkey,
                    &escape_root,
                    fee,
                    escape_signed_only,
                );
                let account_sig = xcr_sdk::sign_self_contained(&mut active_kp, tx_id.as_bytes());
                let Some(sig) = encode_escape_reg_sig_with_pop(&account_sig, &pop_bytes) else {
                    self.fail("Could not encode escape key proof of possession.");
                    return;
                };
                let req = NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
                    tx_id,
                    account,
                    pubkey,
                    escape_root,
                    fee,
                    escape_signed_only,
                    sig,
                });
                match xcr_p2p::rpc_call(endpoint, &req, std::time::Duration::from_secs(20)) {
                    Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        self.ok("Registered your FORS-SHAKE256 escape key on the network.");
                        self.handle_key_rotation(KeyRotationCommand::Refresh);
                    }
                    Ok(NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
        }
    }
}
