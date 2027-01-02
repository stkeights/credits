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

//! Wallet-side logic for the vault guardian key, shared by Credits Desktop and Credits Mobile
//! (`docs/QUANTUM_READINESS.md` item 12).
//!
//! The guardian key signs vault recovery authorizations with one-time (WOTS+) keys, so each
//! device keeps a durable counter of the ones it used. A wallet restored from its 24 words has
//! no counter and so can't sign with a key made elsewhere. Here it registers a **fresh** key
//! instead, signed by the account key ([`GuardianAction::RegisterFresh`]).
//!
//! Files, per account and network, under the app's data folder:
//! `guardian/<account>-<network>/gen-<n>/guardian-key.txt` (no secret: the key is rebuilt from
//! the seed) and `guardian/<account>-<network>/leaves/` (the one-time key counters).

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use crate::vault_session::{SidecarKind, SidecarScope};
use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};
use xcr_crypto::{PublicKey, Signature, SignatureScheme};
use xcr_p2p::{GuardianRegistrationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Address;
use xcr_sdk::FileLeafStore;
use xcr_sdk::guardian_keys::{
    DeviceGuardianKey, GuardianRecord, StatelessGuardianKey,
    sign_guardian_registration_with_keypair,
};

use crate::payments::PaymentsCtx;

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Remaining WOTS+ leaf threshold below which [`GuardianStatus::low_signatures_warning`] warns
/// the user to rotate proactively (`[S5-C4]`).
pub const GUARDIAN_LOW_SIGNATURES_WARNING: u32 = 100;

/// Sentinel `signatures_left` value reported in [`GuardianStatus::Ready`] for unlimited
/// stateless post-quantum guardian keys (`StatelessGuardianKey`, `[S5-C4]`).
pub const STATELESS_GUARDIAN_UNLIMITED_SIGNATURES: u32 = u32::MAX;

/// One action from the apps' guardian card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardianAction {
    /// Ask the network for the account's guardian key and check this device's.
    Refresh,
    /// Make a fresh guardian key on this device and register it, signed by the account key.
    RegisterFresh,
    /// Derive and register a stateless post-quantum guardian key (`StatelessGuardianKey`, e.g.
    /// NIST Level-5 `SignatureScheme::SlhDsa256s` `0x07` or `HybridSchnorr25519MlDsa65`) with
    /// unlimited 1,000-year signing and zero WOTS+ leaf exhaustion (`[S5-C4]`).
    RegisterStateless { scheme: SignatureScheme },
    /// Proactively rotate to a fresh stateless `SLH-DSA-256s` (`0x07`) guardian while the
    /// current guardian stays in force during the 24-hour overlap window (zero unprotected gap;
    /// `[S5-C4]`).
    RotateProactive,
    /// Explicitly register a legacy stateful WOTS+ guardian key (`DeviceGuardianKey`) backed by
    /// [`FileLeafStore`] (`C-30a`, for operators opting into `--legacy-wots`).
    RegisterLegacyWots,
}

impl GuardianAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh => None,
            Self::RegisterFresh => Some("Registering a fresh guardian key…"),
            Self::RegisterStateless { .. } => {
                Some("Registering a stateless post-quantum guardian key…")
            }
            Self::RotateProactive => Some("Proactively rotating guardian key (zero-gap)…"),
            Self::RegisterLegacyWots => Some("Registering a legacy WOTS+ guardian key…"),
        }
    }

    pub fn is_background(&self) -> bool {
        matches!(self, Self::Refresh)
    }
}

/// Where the guardian key stands, from this device's point of view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuardianStatus {
    /// Not asked the network yet.
    #[default]
    Unknown,
    /// The account has no guardian key on the network.
    NoneRegistered,
    /// This device holds the key in force and can sign with it.
    Ready {
        generation: u32,
        signatures_left: u32,
    },
    /// This device's key is registered and takes over at `active_from_unix`.
    WaitingForThisDevice {
        generation: u32,
        active_from_unix: u64,
    },
    /// A key this device didn't make is registered and takes over at `active_from_unix`. If
    /// the owner didn't do this on another device, someone else has the 24 words.
    WaitingFromElsewhere {
        generation: u32,
        active_from_unix: u64,
    },
    /// The key in force was made on another device (or before this wallet was restored), so
    /// this device can't sign with it. Register a fresh one.
    NotOnThisDevice { generation: u32 },
    /// This device's key has used all its one-time signatures. Register a fresh one.
    UsedUp { generation: u32 },
}

impl GuardianStatus {
    /// True when the app should offer to register a fresh key (when none is active on this device
    /// or a legacy WOTS+ key is exhausted).
    pub fn can_register(&self) -> bool {
        !matches!(
            self,
            Self::Unknown | Self::Ready { .. } | Self::WaitingForThisDevice { .. }
        )
    }

    /// True when the app should offer atomic **proactive zero-gap rotation** (including while
    /// `Ready`, so the old guardian stays in force during the 24-hour overlap window instead of
    /// forcing an unprotected gap; `[S5-C4]`).
    pub fn can_rotate_proactively(&self) -> bool {
        matches!(
            self,
            Self::NoneRegistered
                | Self::Ready { .. }
                | Self::NotOnThisDevice { .. }
                | Self::UsedUp { .. }
        )
    }

    /// True when a legacy stateful WOTS+ guardian has fewer than
    /// [`GUARDIAN_LOW_SIGNATURES_WARNING`] (`100`) one-time signatures remaining (`[S5-C4]`).
    /// Always `false` for unlimited stateless guardian keys (`signatures_left == u32::MAX`).
    pub fn low_signatures_warning(&self) -> bool {
        matches!(
            self,
            Self::Ready {
                signatures_left, ..
            } if *signatures_left < GUARDIAN_LOW_SIGNATURES_WARNING
        )
    }
}

/// What the guardian card shows. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardianView {
    pub status: GuardianStatus,
    /// The network's record, when it has one.
    pub record: Option<GuardianRecord>,
}

/// Runs `action`, updating `view`. Talks to the node, so call it off the UI thread.
pub fn run(
    action: GuardianAction,
    ctx: &PaymentsCtx<'_>,
    view: &mut GuardianView,
) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let (owner, _, _) = crate::key_change::resolve_active_account_for_seed(&seed);
    match action {
        GuardianAction::Refresh => {
            let record = fetch_record(ctx.node, &owner)?;
            *view = describe(ctx, &owner, record);
            Ok(String::new())
        }
        GuardianAction::RegisterFresh => {
            // `C-30a`: Default fresh guardian registration to stateless PQ `StatelessGuardianKey`
            // (`SLH-DSA-256s` `0x07`) with unlimited 1,000-year signing and zero WOTS+ leaf exhaustion.
            let msg = register_stateless_guardian(ctx, &seed, &owner, SignatureScheme::SlhDsa256s)?;
            if let Ok(record) = fetch_record(ctx.node, &owner) {
                *view = describe(ctx, &owner, record);
            }
            Ok(msg)
        }
        GuardianAction::RegisterStateless { scheme } => {
            let msg = register_stateless_guardian(ctx, &seed, &owner, scheme)?;
            if let Ok(record) = fetch_record(ctx.node, &owner) {
                *view = describe(ctx, &owner, record);
            }
            Ok(msg)
        }
        GuardianAction::RotateProactive => {
            let msg = register_stateless_guardian(ctx, &seed, &owner, SignatureScheme::SlhDsa256s)?;
            if let Ok(record) = fetch_record(ctx.node, &owner) {
                *view = describe(ctx, &owner, record);
            }
            Ok(msg)
        }
        GuardianAction::RegisterLegacyWots => {
            let msg = register_legacy_wots_guardian(ctx, &seed, &owner)?;
            if let Ok(record) = fetch_record(ctx.node, &owner) {
                *view = describe(ctx, &owner, record);
            }
            Ok(msg)
        }
    }
}

fn account_dir(ctx: &PaymentsCtx<'_>, owner: &Address) -> PathBuf {
    ctx.dir
        .join("guardian")
        .join(format!("{}-{}", owner.short_hex(), ctx.network))
}

fn leaves_dir(ctx: &PaymentsCtx<'_>, owner: &Address) -> PathBuf {
    account_dir(ctx, owner).join("leaves")
}

fn generation_dir(ctx: &PaymentsCtx<'_>, owner: &Address, generation: u32) -> PathBuf {
    account_dir(ctx, owner).join(format!("gen-{generation}"))
}

/// Every legacy stateful WOTS+ guardian key this device made for `owner`, any generation.
pub fn device_keys(ctx: &PaymentsCtx<'_>, owner: &Address) -> Vec<DeviceGuardianKey> {
    let Ok(entries) = fs::read_dir(account_dir(ctx, owner)) else {
        return Vec::new();
    };
    let mut keys: Vec<DeviceGuardianKey> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("gen-"))
        .filter_map(|e| DeviceGuardianKey::load(&e.path()).ok().flatten())
        .collect();
    keys.sort_by_key(|k| k.generation);
    keys
}

/// Every stateless post-quantum guardian key (`StatelessGuardianKey`, `[S5-C4]`) saved on this
/// device for `owner`, any generation.
pub fn stateless_keys(ctx: &PaymentsCtx<'_>, owner: &Address) -> Vec<StatelessGuardianKey> {
    let Ok(entries) = fs::read_dir(account_dir(ctx, owner)) else {
        return Vec::new();
    };
    let mut keys: Vec<StatelessGuardianKey> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("gen-"))
        .filter_map(|e| StatelessGuardianKey::load(&e.path()).ok().flatten())
        .collect();
    keys.sort_by_key(|k| k.generation);
    keys
}

/// Attempts deterministic seed recovery of a [`StatelessGuardianKey`] matching `expected_root`
/// at `generation` across all supported stateless PQ schemes (`SLH-DSA-256s` `0x07`,
/// `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`), allowing a restored wallet on a fresh
/// device to sign immediately without any local leaf counter (`[S5-C4]`).
fn recover_stateless_key_from_seed(
    seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    expected_root: xcr_primitives::Hash32,
) -> Option<StatelessGuardianKey> {
    const SCHEMES: [SignatureScheme; 4] = [
        SignatureScheme::SlhDsa256s,
        SignatureScheme::HybridSchnorr25519MlDsa65,
        SignatureScheme::HybridMlDsa87,
        SignatureScheme::SlhDsa,
    ];
    for scheme in SCHEMES {
        if let Some(k) = StatelessGuardianKey::derive_with_scheme(scheme, seed, owner, generation)
            && k.root == expected_root
        {
            return Some(k);
        }
    }
    None
}

fn net_err(e: &io::Error) -> String {
    format!("Couldn't reach the network ({e}). Try again.")
}

/// The account's guardian record on the network (`None`: it has none).
pub fn fetch_record(
    node: std::net::SocketAddr,
    owner: &Address,
) -> Result<Option<GuardianRecord>, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetGuardianKey { owner: *owner },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::GuardianKeyRecord(g)) => Ok(g.registered.then_some(GuardianRecord {
            generation: g.generation,
            root: g.root,
            active_from_unix: g.active_from_unix,
            previous_root: g.previous_root,
        })),
        Ok(NodeRpcResponse::Error(m)) => Err(format!(
            "This network doesn't know guardian keys yet ({m})."
        )),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

fn signatures_left(ctx: &PaymentsCtx<'_>, owner: &Address, key: &DeviceGuardianKey) -> Option<u32> {
    FileLeafStore::open(leaves_dir(ctx, owner))
        .ok()?
        .remaining_signatures(&key.root)
        .ok()
}

fn describe(
    ctx: &PaymentsCtx<'_>,
    owner: &Address,
    record: Option<GuardianRecord>,
) -> GuardianView {
    let Some(r) = record else {
        return GuardianView {
            status: GuardianStatus::NoneRegistered,
            record: None,
        };
    };
    let s_keys = stateless_keys(ctx, owner);
    let d_keys = device_keys(ctx, owner);
    let has_stateless = |root| {
        s_keys.iter().any(|k| k.root == root)
            || ctx.seed.is_some_and(|seed| {
                recover_stateless_key_from_seed(&seed, owner, r.generation, root).is_some()
                    || r.generation
                        .checked_sub(1)
                        .and_then(|prev| recover_stateless_key_from_seed(&seed, owner, prev, root))
                        .is_some()
            })
    };
    let mine_wots = |root| d_keys.iter().find(|k| k.root == root);
    let now = ctx.now_unix;
    let in_force = r.key_in_force(now);
    let status = if r.is_waiting(now) {
        if has_stateless(r.root) || mine_wots(r.root).is_some() {
            GuardianStatus::WaitingForThisDevice {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        } else {
            GuardianStatus::WaitingFromElsewhere {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        }
    } else if in_force.is_some_and(has_stateless) {
        GuardianStatus::Ready {
            generation: r.generation,
            signatures_left: STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
        }
    } else {
        match in_force.and_then(mine_wots) {
            Some(k) => match signatures_left(ctx, owner, k) {
                Some(0) => GuardianStatus::UsedUp {
                    generation: r.generation,
                },
                Some(left) => GuardianStatus::Ready {
                    generation: r.generation,
                    signatures_left: left,
                },
                None => GuardianStatus::NotOnThisDevice {
                    generation: r.generation,
                },
            },
            None => GuardianStatus::NotOnThisDevice {
                generation: r.generation,
            },
        }
    };
    GuardianView {
        status,
        record: Some(r),
    }
}

/// Derives, saves, and registers a stateless post-quantum [`StatelessGuardianKey`]
/// (`SignatureScheme::SlhDsa256s` `0x07`, `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, or
/// `SlhDsa`), supporting both initial registration and atomic **proactive zero-gap rotation**
/// while an existing guardian remains in force (`[S5-C4]`).
pub fn register_stateless_guardian(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    owner: &Address,
    scheme: SignatureScheme,
) -> Result<String, String> {
    let record = fetch_record(ctx.node, owner)?;
    let generation = GuardianRecord::next_generation(record.as_ref());
    let key = StatelessGuardianKey::derive_with_scheme(scheme, seed, owner, generation)
        .ok_or_else(|| format!("unsupported stateless guardian scheme: {scheme:?}"))?;
    let dir = generation_dir(ctx, owner, generation);
    key.save(&dir)
        .map_err(|e| format!("Couldn't save the stateless guardian key: {e}"))?;

    let (active_owner, mut account_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seed);
    let signing_owner = if active_owner == *owner {
        active_owner
    } else {
        account_kp = xcr_sdk::account_keypair(seed);
        *owner
    };
    let reg = key
        .plan_registration_with_keypair(
            &crate::cli_chain(),
            &signing_owner,
            &mut account_kp,
            record.as_ref(),
            ctx.now_unix,
        )
        .map_err(|e| format!("Couldn't sign guardian registration: {e:?}"))?;
    let req = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: reg.tx_id,
        owner: reg.owner,
        owner_pubkey: reg.owner_pubkey,
        generation: reg.generation,
        new_root: reg.new_root,
        active_from_unix: reg.active_from_unix,
        sig: reg.sig,
    });
    match rpc_call(ctx.node, &req, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => Ok(if record.is_none() {
            format!(
                "Stateless guardian key ({scheme:?}) registered with unlimited 1,000-year signing."
            )
        } else {
            format!(
                "Proactive stateless guardian key ({scheme:?}, gen {generation}) registered. It takes over on {}; until then the current guardian stays in force with zero gap.",
                xcr_sdk::format_utc_minute(reg.active_from_unix)
            )
        }),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

/// CLI/wallet helper registering (or proactively rotating) a stateless post-quantum guardian key
/// (`StatelessGuardianKey`, defaulting to `SignatureScheme::SlhDsa256s` `0x07` when chosen by
/// caller; `[S5-C4]`).
///
/// Enforces `SlotRole::Decoy` isolation via [`SidecarScope`] so duress unlocks NEVER read the
/// primary wallet's `.accountbinding` or write into the primary wallet's guardian directory.
pub fn cli_register_stateless_guardian(
    wallet_path: &WalletFile,
    dir: &Path,
    scheme: SignatureScheme,
    now_unix: u64,
    node: SocketAddr,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (owner, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let network = crate::cli_network();
    let scoped_dir: PathBuf = if role.is_decoy() {
        SidecarScope::for_role(wallet_path.path(), seed.as_bytes(), role).resolve_path(
            wallet_path.path(),
            network,
            SidecarKind::GuardianDir,
        )
    } else {
        dir.to_path_buf()
    };
    let net_tag = crate::wallet_file::network_file_name(network);
    let mut ctx = PaymentsCtx {
        seed: Some(*seed.as_bytes()),
        node,
        dir: &scoped_dir,
        network: net_tag,
        now_unix,
    };
    let res = register_stateless_guardian(&ctx, seed.as_bytes(), &owner, scheme)
        .map_err(io::Error::other);
    if let Some(ref mut s) = ctx.seed {
        xcr_crypto::zeroize_bytes(s);
    }
    res
}

/// CLI/wallet helper signing a vault recovery or emergency cancel authorization using the active
/// guardian key (preferring stateless [`StatelessGuardianKey`] with zero leaf state; `[S5-C4]`).
///
/// Enforces `SlotRole::Decoy` isolation via [`SidecarScope`] so duress unlocks NEVER read or
/// mutate the primary wallet's guardian key files or leaf store.
pub fn cli_authorize_stateless_guardian(
    wallet_path: &WalletFile,
    dir: &Path,
    message: &[u8],
    now_unix: u64,
    node: SocketAddr,
) -> io::Result<(PublicKey, Signature)> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let network = crate::cli_network();
    let scoped_dir: PathBuf = if role.is_decoy() {
        SidecarScope::for_role(wallet_path.path(), seed.as_bytes(), role).resolve_path(
            wallet_path.path(),
            network,
            SidecarKind::GuardianDir,
        )
    } else {
        dir.to_path_buf()
    };
    let net_tag = crate::wallet_file::network_file_name(network);
    let mut ctx = PaymentsCtx {
        seed: Some(*seed.as_bytes()),
        node,
        dir: &scoped_dir,
        network: net_tag,
        now_unix,
    };
    let res = authorize_vault_recovery_with_pubkey(&ctx, message).map_err(io::Error::other);
    if let Some(ref mut s) = ctx.seed {
        xcr_crypto::zeroize_bytes(s);
    }
    res
}

/// Reconciles a legacy stateful WOTS+ guardian key's local [`FileLeafStore`] counter against
/// the highest WOTS+ leaf index observed on chain (`C-30a`), advancing monotonically without ever
/// rewinding a higher local counter.
pub fn reconcile_guardian_wots_leaf_store(
    ctx: &PaymentsCtx<'_>,
    owner: &Address,
    key_root: &xcr_primitives::Hash32,
    highest_used_leaf: Option<u32>,
) -> io::Result<u32> {
    let leaves = FileLeafStore::open(leaves_dir(ctx, owner))?;
    leaves.reconcile_on_chain_leaf(key_root, highest_used_leaf)
}

/// Explicitly registers a legacy stateful WOTS+ guardian key (`DeviceGuardianKey`) backed by
/// [`FileLeafStore`]. New registrations should prefer [`GuardianAction::RegisterFresh`] /
/// [`register_stateless_guardian`] (`SLH-DSA-256s`).
pub fn register_legacy_wots_guardian(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    owner: &Address,
) -> Result<String, String> {
    let record = fetch_record(ctx.node, owner)?;
    let generation = GuardianRecord::next_generation(record.as_ref());
    let dir = generation_dir(ctx, owner, generation);
    let leaves = FileLeafStore::open(leaves_dir(ctx, owner)).map_err(|e| e.to_string())?;

    // A key this device already made for this generation but never got registered (the
    // network didn't answer, say) is sent again rather than replaced. It has never signed.
    // A key file a newer version wrote is never replaced: that version may have registered it.
    let existing = match DeviceGuardianKey::load(&dir) {
        Err(e) if xcr_sdk::key_file::is_newer_format_error(&e) => return Err(e.to_string()),
        loaded => loaded.ok().flatten(),
    }
    .filter(|k| k.generation == generation && leaves.next_unused_leaf(&k.root).ok() == Some(0));
    let key = match existing {
        Some(k) => k,
        None => {
            let k = DeviceGuardianKey::create(seed, owner, generation);
            // Durably remember the key and start its counter before the network hears of it,
            // so a key the network knows is never one this device has forgotten.
            k.save(&dir)
                .map_err(|e| format!("Couldn't save the guardian key: {e}"))?;
            leaves
                .register_new_key(&k.root)
                .map_err(|e| format!("Couldn't save the guardian key: {e}"))?;
            k
        }
    };

    let start = GuardianRecord::start_time_for(record.as_ref(), ctx.now_unix);
    let (active_owner, mut account_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seed);
    if active_owner != *owner {
        account_kp = xcr_sdk::account_keypair(seed);
    }
    let reg = sign_guardian_registration_with_keypair(
        &crate::cli_chain(),
        *owner,
        &mut account_kp,
        generation,
        key.root,
        start,
    )
    .map_err(|e| format!("Couldn't sign legacy WOTS+ guardian registration: {e}"))?;
    let req = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: reg.tx_id,
        owner: reg.owner,
        owner_pubkey: reg.owner_pubkey,
        generation: reg.generation,
        new_root: reg.new_root,
        active_from_unix: reg.active_from_unix,
        sig: reg.sig,
    });
    match rpc_call(ctx.node, &req, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => Ok(if record.is_none() {
            String::from("Guardian key registered. This device can sign vault recoveries again.")
        } else {
            format!(
                "Fresh guardian key registered. It takes over on {}; until then the old one stays in force.",
                xcr_sdk::format_utc_minute(start)
            )
        }),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

/// Queries on-chain vault activity via `GetVaultState` (`C-30a`) to establish a conservative
/// lower bound on legacy WOTS+ guardian leaves already consumed by cancelled/completed vault
/// withdrawals so a stale local [`FileLeafStore`] never reuses a WOTS+ leaf index.
fn fetch_onchain_guardian_highest_used_leaf(
    node: SocketAddr,
    owner: &Address,
) -> Result<Option<u32>, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetVaultState { owner: *owner },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::VaultInfo(info)) => {
            let historical = info
                .next_withdrawal_id
                .saturating_sub(1)
                .saturating_sub(info.pending.len() as u64);
            Ok(historical
                .checked_sub(1)
                .map(|idx| u32::try_from(idx).unwrap_or(u32::MAX)))
        }
        Ok(NodeRpcResponse::Error(m)) => Err(format!(
            "Could not reconcile WOTS+ guardian leaf counter with node ({m})."
        )),
        Ok(other) => Err(format!(
            "Unexpected reply while reconciling WOTS+ guardian leaf counter: {other:?}"
        )),
        Err(e) => Err(net_err(&e)),
    }
}

/// Signs a vault recovery or emergency cancel authorization with the guardian key in force,
/// returning `(guardian_public_key, signature)`. Prefers stateless post-quantum guardian keys
/// ([`StatelessGuardianKey`], unlimited signatures, zero leaf counter; `[S5-C4]`), falling back
/// cleanly to legacy stateful WOTS+ (`DeviceGuardianKey`) when registered.
pub fn authorize_vault_recovery_with_pubkey(
    ctx: &PaymentsCtx<'_>,
    message: &[u8],
) -> Result<(PublicKey, Signature), String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let (owner, _, _) = crate::key_change::resolve_active_account_for_seed(&seed);
    let record = fetch_record(ctx.node, &owner)?
        .ok_or_else(|| String::from("This wallet has no guardian key on the network."))?;
    let root = record
        .key_in_force(ctx.now_unix)
        .ok_or_else(|| String::from("No guardian key is in force yet."))?;

    // 1. Stateless post-quantum guardian key (saved on disk OR deterministically recovered from
    //    seed after restore; zero WOTS+ leaf exhaustion!).
    let stateless_match = stateless_keys(ctx, &owner)
        .into_iter()
        .find(|k| k.root == root)
        .or_else(|| recover_stateless_key_from_seed(&seed, &owner, record.generation, root))
        .or_else(|| {
            record
                .generation
                .checked_sub(1)
                .and_then(|prev| recover_stateless_key_from_seed(&seed, &owner, prev, root))
        });
    if let Some(skey) = stateless_match {
        let sig = skey
            .authorize(&seed, &owner, message)
            .ok_or_else(|| String::from("Stateless guardian key failed to sign."))?;
        return Ok((skey.public_key(), sig));
    }

    // 2. Legacy stateful WOTS+ guardian key (reconcile against on-chain vault state, then
    //    durably reserve one leaf before signing).
    let key = device_keys(ctx, &owner)
        .into_iter()
        .find(|k| k.root == root)
        .ok_or_else(|| {
            String::from(
                "The guardian key in force was made on another device. Register a fresh one here.",
            )
        })?;
    let onchain_highest_used = fetch_onchain_guardian_highest_used_leaf(ctx.node, &owner)?;
    let mut leaves = FileLeafStore::open(leaves_dir(ctx, &owner)).map_err(|e| e.to_string())?;
    let _ = leaves
        .reconcile_on_chain_leaf(&key.root, onchain_highest_used)
        .map_err(|e| format!("Could not verify WOTS+ guardian leaf counter: {e}"))?;
    let sig = key
        .authorize(&seed, &owner, message, &mut leaves)
        .map_err(|e| format!("The guardian key can't sign: {e:?}"))?;
    let pk = PublicKey {
        scheme: SignatureScheme::WotsPlusMerkle,
        merkle_root: key.root,
    };
    Ok((pk, sig))
}

/// Signs a vault recovery authorization with the guardian key in force, if this device holds
/// it. Stateless guardians need no leaf counter; legacy WOTS+ guardians reserve a leaf first.
pub fn authorize_vault_recovery(
    ctx: &PaymentsCtx<'_>,
    message: &[u8],
) -> Result<Signature, String> {
    authorize_vault_recovery_with_pubkey(ctx, message).map(|(_, sig)| sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use xcr_p2p::{ChannelTag, DatagramEndpoint, GuardianKeyWire};
    use xcr_primitives::Hash32;

    #[test]
    fn stateless_slh_dsa_256s_guardian_registers_proactively_rotates_and_signs_unlimited() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_stateless_guardian_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let seed = [0x6b; 32];
        let owner = xcr_sdk::account_keypair(&seed).address();
        let stored: Arc<Mutex<Option<GuardianRecord>>> = Arc::new(Mutex::new(None));
        let stored_bg = Arc::clone(&stored);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc502, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetGuardianKey { owner } => {
                        let guard = stored_bg.lock().unwrap();
                        let wire = match &*guard {
                            Some(r) => GuardianKeyWire {
                                owner,
                                registered: true,
                                generation: r.generation,
                                root: r.root,
                                active_from_unix: r.active_from_unix,
                                previous_root: r.previous_root,
                            },
                            None => GuardianKeyWire {
                                owner,
                                registered: false,
                                generation: 0,
                                root: Hash32::ZERO,
                                active_from_unix: 0,
                                previous_root: Hash32::ZERO,
                            },
                        };
                        NodeRpcResponse::GuardianKeyRecord(wire)
                    }
                    NodeRpcRequest::RegisterGuardianKey(reg) => {
                        let mut guard = stored_bg.lock().unwrap();
                        let next = GuardianRecord::after_registration(
                            guard.as_ref(),
                            reg.generation,
                            reg.new_root,
                            reg.active_from_unix,
                        )
                        .expect("valid guardian registration");
                        *guard = Some(next);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: reg.tx_id,
                            amount: xcr_primitives::Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "guardian registered".into(),
                        }
                    }
                    other => panic!("unexpected guardian RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let now = 1_800_000_000u64;
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node: node_addr,
            dir: &dir,
            network: "practice",
            now_unix: now,
        };
        let mut view = GuardianView::default();

        // 1. Register stateless `SLH-DSA-256s` (`0x07`) guardian (gen 1).
        let msg = run(
            GuardianAction::RegisterStateless {
                scheme: SignatureScheme::SlhDsa256s,
            },
            &ctx,
            &mut view,
        )
        .unwrap();
        assert!(msg.contains("unlimited"));
        assert_eq!(
            view.status,
            GuardianStatus::Ready {
                generation: 1,
                signatures_left: STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
            }
        );
        assert!(view.status.can_rotate_proactively());
        assert!(!view.status.low_signatures_warning());
        assert!(
            GuardianStatus::Ready {
                generation: 1,
                signatures_left: 50,
            }
            .low_signatures_warning()
        );

        // 2. Sign vault authorization without ANY WOTS+ leaf file and verify against record!
        let (pk, sig) = authorize_vault_recovery_with_pubkey(&ctx, b"cancel-vault-42").unwrap();
        assert_eq!(pk.scheme, SignatureScheme::SlhDsa256s);
        let rec = view.record.as_ref().unwrap();
        assert!(StatelessGuardianKey::verify_against_record(
            rec,
            now,
            b"cancel-vault-42",
            &sig
        ));
        assert!(!leaves_dir(&ctx, &owner).exists());

        // 3. Proactive zero-gap rotation while `Ready`: gen 2 schedules in 24h while gen 1
        //    STILL signs immediately during the overlap window!
        let rot_msg = run(GuardianAction::RotateProactive, &ctx, &mut view).unwrap();
        assert!(rot_msg.contains("zero gap"));
        assert!(matches!(
            view.status,
            GuardianStatus::WaitingForThisDevice { generation: 2, .. }
        ));
        let (pk_overlap, sig_overlap) =
            authorize_vault_recovery_with_pubkey(&ctx, b"overlap-auth").unwrap();
        assert_eq!(pk_overlap, pk);
        assert!(StatelessGuardianKey::verify_against_record(
            view.record.as_ref().unwrap(),
            now,
            b"overlap-auth",
            &sig_overlap
        ));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_wots_guardian_registers_and_reconciles_live_onchain_leaf_counter() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_legacy_wots_guardian_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let seed = [0x6c; 32];
        let owner = xcr_sdk::account_keypair(&seed).address();
        let stored: Arc<Mutex<Option<GuardianRecord>>> = Arc::new(Mutex::new(None));
        let stored_bg = Arc::clone(&stored);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind_loopback(0xc503, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetGuardianKey { owner } => {
                        let guard = stored_bg.lock().unwrap();
                        let wire = match &*guard {
                            Some(r) => GuardianKeyWire {
                                owner,
                                registered: true,
                                generation: r.generation,
                                root: r.root,
                                active_from_unix: r.active_from_unix,
                                previous_root: r.previous_root,
                            },
                            None => GuardianKeyWire {
                                owner,
                                registered: false,
                                generation: 0,
                                root: Hash32::ZERO,
                                active_from_unix: 0,
                                previous_root: Hash32::ZERO,
                            },
                        };
                        NodeRpcResponse::GuardianKeyRecord(wire)
                    }
                    NodeRpcRequest::RegisterGuardianKey(reg) => {
                        let mut guard = stored_bg.lock().unwrap();
                        let next = GuardianRecord::after_registration(
                            guard.as_ref(),
                            reg.generation,
                            reg.new_root,
                            reg.active_from_unix,
                        )
                        .expect("valid legacy WOTS+ registration");
                        *guard = Some(next);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: reg.tx_id,
                            amount: xcr_primitives::Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "legacy guardian registered".into(),
                        }
                    }
                    NodeRpcRequest::GetVaultState { owner } => {
                        // Simulate 4 historical withdrawals already cancelled/completed on chain
                        // (`next_withdrawal_id = 5`, `pending = []` -> highest_used_leaf = Some(3),
                        // so reconciled next_unused_leaf must jump to >= 4!).
                        NodeRpcResponse::VaultInfo(xcr_p2p::VaultInfoWire {
                            owner,
                            balance: xcr_primitives::Amount::from_credits(100).unwrap(),
                            timelock_ms: 86_400_000,
                            now_ms: 1_800_000_000_000,
                            has_active_guardian: true,
                            pending: Vec::new(),
                            next_withdrawal_id: 5,
                        })
                    }
                    other => panic!("unexpected legacy guardian RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let now = 1_800_000_000u64;
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node: node_addr,
            dir: &dir,
            network: "practice",
            now_unix: now,
        };
        let mut view = GuardianView::default();

        // 1. `GuardianAction::RegisterLegacyWots` registers a stateful WOTS+ guardian (NOT SLH-DSA).
        let msg = run(GuardianAction::RegisterLegacyWots, &ctx, &mut view).unwrap();
        assert!(msg.contains("Guardian key registered"));
        assert!(stateless_keys(&ctx, &owner).is_empty());
        let wots_keys = device_keys(&ctx, &owner);
        assert_eq!(wots_keys.len(), 1);
        let root = wots_keys[0].root;
        assert_eq!(
            FileLeafStore::open(leaves_dir(&ctx, &owner))
                .unwrap()
                .next_unused_leaf(&root)
                .unwrap(),
            0
        );

        // 2. Signing reconciles against live `GetVaultState` (4 historical vault withdrawals ->
        //    fast-forwards local counter from 0 to 4, then consumes leaf 4 -> next_unused == 5!).
        let (pk, sig) = authorize_vault_recovery_with_pubkey(&ctx, b"cancel-vault-5").unwrap();
        assert_eq!(pk.scheme, SignatureScheme::WotsPlusMerkle);
        assert!(pk.verify(b"cancel-vault-5", &sig));
        let next_after = FileLeafStore::open(leaves_dir(&ctx, &owner))
            .unwrap()
            .next_unused_leaf(&root)
            .unwrap();
        assert_eq!(
            next_after, 5,
            "live on-chain leaf reconciliation must jump past leaves 0..=3 before signing leaf 4"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
