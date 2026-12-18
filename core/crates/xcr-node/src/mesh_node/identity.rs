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

//! The node's own identity key and its node wallet: created on first run, loaded afterwards.

use super::*;
use xcr_secrets::key_file::{NODE_IDENTITY, PLAIN_WALLET, SEALED_WALLET};

pub(super) const NODE_KEY_MAGIC: [u8; 8] = *b"XCRNKEY1";
pub(super) const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Loads this node's peer and validator identity, or makes one.
///
/// An identity made by an earlier build is guessable (`docs/QUANTUM_READINESS.md` §3.4): anyone
/// could sign votes as this validator. It holds no money and committees are elected afresh each
/// epoch, so it is replaced automatically; the old file is kept beside it for reference.
///
/// The magic is the format's version ([`xcr_secrets::key_file::NODE_IDENTITY`]). A file a newer
/// version wrote is refused and left as it is (the node does not start); a file that is not an
/// identity at all is moved aside to `node_identity.unreadable.bin`, never overwritten. The key
/// is written so only this user can read it ([`xcr_secrets::write_owner_only_file`]). A key an
/// older build left readable by others is rewritten the same way the next time it loads.
pub(super) fn load_or_create_node_identity(data_dir: &Path) -> io::Result<PeerIdentity> {
    let key_path = data_dir.join("node_identity.bin");
    if key_path.exists() {
        let raw = fs::read(&key_path)?;
        NODE_IDENTITY.refuse_newer(&key_path, &raw)?;
        if raw.len() != 40 || raw[..8] != NODE_KEY_MAGIC {
            let aside = data_dir.join("node_identity.unreadable.bin");
            xcr_durable_fs::rename_durably(&key_path, &aside)?;
            println!(
                "{} could not be read, so this node has a new identity. The old file is in {}.",
                key_path.display(),
                aside.display()
            );
        } else {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw[8..40]);
            if xcr_secrets::is_current_seed(&seed) {
                // An identity from before this write was a normal file (readable by every
                // user on the machine). Replace it with the same bytes, owner-only. One that
                // is already private is left where it is.
                if !xcr_secrets::is_owner_only(&key_path) {
                    xcr_secrets::write_owner_only_file(&key_path, &raw)?;
                }
                return Ok(PeerIdentity::from_seed(seed));
            }
            let old = data_dir.join("node_identity.earlier-build.bin");
            fs::rename(&key_path, &old)?;
            println!(
                "Replaced this node's identity: it was made by an earlier build and could be guessed. The old key is in {}.",
                old.display()
            );
        }
    }
    let seed = xcr_secrets::new_master_seed();
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&NODE_KEY_MAGIC);
    out.extend_from_slice(&seed);
    // Owner-only from the moment the file exists, and the folder is synced, so the move of
    // an old key aside above is durable too: a power cut never leaves the node without a
    // key file it already announced, and never leaves the seed readable by another user.
    xcr_secrets::write_owner_only_file(&key_path, &out)?;
    Ok(PeerIdentity::from_seed(seed))
}

/// The node's own wallet file. An earlier build called it `miner.wallet`.
pub(super) const NODE_WALLET_FILE: &str = "node.wallet";
const EARLIER_NODE_WALLET_FILE: &str = "miner.wallet";

/// Loads or creates `<data_dir>/node.wallet` in standard `XCRSEED1` format so the node can
/// spend the epoch rewards it earned before a person's wallet was named.
///
/// A file left as `miner.wallet` is renamed to `node.wallet` when that name is free. The seed
/// is the same, so the coins stay. A node wallet made by an earlier build is guessable. It may
/// hold rewards, so it is never replaced silently: on mainnet the node refuses to earn into it,
/// and elsewhere it warns. One a newer version wrote is refused with an upgrade message and left
/// as it is. A new one is written owner-only and atomically
/// ([`xcr_secrets::write_owner_only_file`]).
pub(super) fn load_or_create_node_wallet_pubkey(
    data_dir: &Path,
    network: NetworkProfile,
) -> io::Result<PublicKey> {
    let current = data_dir.join(NODE_WALLET_FILE);
    let earlier = data_dir.join(EARLIER_NODE_WALLET_FILE);
    let wallet_path = if !current.exists() && earlier.exists() {
        match fs::rename(&earlier, &current) {
            Ok(()) => current,
            Err(_) => earlier,
        }
    } else {
        current
    };
    let master = if wallet_path.exists() {
        let raw = fs::read(&wallet_path)?;
        PLAIN_WALLET.refuse_newer(&wallet_path, &raw)?;
        SEALED_WALLET.refuse_newer(&wallet_path, &raw)?;
        if raw.len() == 40 && raw[..8] == WALLET_FILE_MAGIC {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw[8..40]);
            if !xcr_secrets::is_current_seed(&seed) {
                let fix = format!(
                    "{} was made by an earlier build and its key can be guessed. Move its money with `xcr-cli move-wallet --wallet {} --new-wallet <new file>`, then delete it so the node makes a new one",
                    wallet_path.display(),
                    wallet_path.display()
                );
                if network == NetworkProfile::Mainnet {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, fix));
                }
                println!("Warning: {fix}.");
            }
            seed
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupted node.wallet header",
            ));
        }
    } else {
        let seed = xcr_secrets::new_master_seed();
        let mut buf = Vec::with_capacity(40);
        buf.extend_from_slice(&WALLET_FILE_MAGIC);
        buf.extend_from_slice(&seed);
        xcr_secrets::write_owner_only_file(&wallet_path, &buf)?;
        seed
    };
    // The key for this network ([`xcr_secrets::network_seed`]): `xcr-cli --testnet` (or `--devnet`)
    // spends from the same file with the same key.
    let account_seed =
        xcr_contracts::keys::account_secret(&xcr_secrets::network_seed(&master, network));
    Ok(Keypair::from_seed(xcr_contracts::keys::ACCOUNT_SCHEME, account_seed).public_key())
}

/// Reads the 32-byte master seed from `<data_dir>/node.wallet` (`XCRSEED1` 8-byte header + 32-byte
/// seed), returning `Ok(None)` when no node wallet file exists yet so the local owner wallet can
/// sweep early Epoch-0+ rewards earned before a personal reward destination was configured.
pub fn load_node_wallet_seed(data_dir: &Path) -> io::Result<Option<[u8; 32]>> {
    let current = data_dir.join(NODE_WALLET_FILE);
    let earlier = data_dir.join(EARLIER_NODE_WALLET_FILE);
    let wallet_path = if current.exists() {
        current
    } else if earlier.exists() {
        earlier
    } else {
        return Ok(None);
    };
    let raw = fs::read(&wallet_path)?;
    PLAIN_WALLET.refuse_newer(&wallet_path, &raw)?;
    SEALED_WALLET.refuse_newer(&wallet_path, &raw)?;
    if raw.len() != 40 || raw[..8] != WALLET_FILE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted node.wallet header",
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..40]);
    Ok(Some(seed))
}

/// File in the node data folder that names the wallet new rewards should reach.
///
/// Holds either a 33-byte [`PublicKey`] ([`pay_to_bytes`]) or a UTF-8 `@handle.xcr` string
/// ([`pay_to_handle_bytes`]). The wallet seed and passphrase never go in it.
pub const PAY_TO_FILE: &str = "pay_to.pub";

/// Owner-signed reward routing policy file in the node data folder.
///
/// Binds reward routing and optional weighted multi-recipient splits to the initial node owner's
/// account key so guest wallet logins on a shared machine cannot redirect epoch rewards.
pub const PAY_TO_POLICY_FILE: &str = "pay_to.policy";

/// Domain-separation tag for [`SignedRewardPolicy`] signatures.
pub const REWARD_POLICY_DOMAIN: &str = "XCR.NODE.REWARD_POLICY.V1";

/// Maximum weighted payout destinations permitted in one [`SignedRewardPolicy`].
pub const MAX_REWARD_POLICY_TARGETS: usize = 32;

const REWARD_POLICY_MAGIC: [u8; 8] = *b"XCRPOL01";
const MAX_REWARD_POLICY_SIG_BYTES: usize = 16_384;
const MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT: u64 = 1_024;

/// 1 scheme byte and 32 merkle-root bytes.
pub fn pay_to_bytes(pk: &PublicKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = pk.scheme as u8;
    out[1..].copy_from_slice(pk.merkle_root.as_bytes());
    out
}

/// The public key in a [`PAY_TO_FILE`], or `None` when the bytes are not that format.
pub fn pay_to_pubkey(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32(root),
    })
}

/// Encodes a human-readable `@handle.xcr` string in canonical UTF-8 form for [`PAY_TO_FILE`].
pub fn pay_to_handle_bytes(raw_handle: &str) -> Option<Vec<u8>> {
    let norm = xcr_contracts::handles::normalize_xcr_handle(raw_handle)?;
    Some(format!("@{norm}.xcr").into_bytes())
}

/// Destination named by [`PAY_TO_FILE`] or an entry in [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewardTarget {
    /// Direct 33-byte account public key (follows rotated active spend key in the ledger).
    Pubkey(PublicKey),
    /// Canonical lowercase normalized handle (`"alice"` for `@alice.xcr`).
    Handle(String),
}

impl RewardTarget {
    /// Builds a [`RewardTarget::Handle`] after normalizing `raw_handle`.
    pub fn from_handle(raw_handle: &str) -> Option<Self> {
        xcr_contracts::handles::normalize_xcr_handle(raw_handle).map(Self::Handle)
    }

    fn normalized(&self) -> Option<Self> {
        match self {
            Self::Pubkey(pk) => Some(Self::Pubkey(*pk)),
            Self::Handle(raw) => Self::from_handle(raw),
        }
    }

    fn is_canonical(&self) -> bool {
        match self {
            Self::Pubkey(_) => true,
            Self::Handle(h) => {
                xcr_contracts::handles::normalize_xcr_handle(h).as_deref() == Some(h.as_str())
            }
        }
    }
}

/// Parses [`PAY_TO_FILE`] bytes as either a 33-byte [`PublicKey`] or a UTF-8 `@handle.xcr` target.
pub fn pay_to_target(bytes: &[u8]) -> Option<RewardTarget> {
    if let Some(pk) = pay_to_pubkey(bytes) {
        return Some(RewardTarget::Pubkey(pk));
    }
    let text = std::str::from_utf8(bytes).ok()?;
    RewardTarget::from_handle(text)
}

/// Reads `<data_dir>/pay_to.pub` as either a 33-byte [`PublicKey`] or a UTF-8 `@handle.xcr` target.
pub fn read_pay_to_target(data_dir: &Path) -> Option<RewardTarget> {
    let raw = fs::read(data_dir.join(PAY_TO_FILE)).ok()?;
    pay_to_target(&raw)
}

/// Weighted payout entry inside a [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewardTargetSpec {
    pub target: RewardTarget,
    pub weight: u16,
}

impl RewardTargetSpec {
    /// Creates a weighted direct-key reward destination (`weight >= 1`).
    pub fn pubkey(pk: PublicKey, weight: u16) -> Option<Self> {
        (weight >= 1).then_some(Self {
            target: RewardTarget::Pubkey(pk),
            weight,
        })
    }

    /// Creates a weighted `@handle.xcr` reward destination (`weight >= 1`), normalizing the handle.
    pub fn handle(raw_handle: &str, weight: u16) -> Option<Self> {
        if weight == 0 {
            return None;
        }
        Some(Self {
            target: RewardTarget::from_handle(raw_handle)?,
            weight,
        })
    }

    fn normalized(&self) -> Option<Self> {
        if self.weight == 0 {
            return None;
        }
        Some(Self {
            target: self.target.normalized()?,
            weight: self.weight,
        })
    }
}

/// Computes the domain-separated signing digest (`"XCR.NODE.REWARD_POLICY.V1"`) for a reward policy.
pub fn reward_policy_digest(
    owner_pubkey: &PublicKey,
    revision: u64,
    targets: &[RewardTargetSpec],
) -> Hash32 {
    let mut canonical = Vec::with_capacity(64 + targets.len() * 40);
    canonical.extend_from_slice(&pay_to_bytes(owner_pubkey));
    canonical.extend_from_slice(&revision.to_le_bytes());
    canonical.extend_from_slice(&(targets.len() as u32).to_le_bytes());
    for spec in targets {
        canonical.extend_from_slice(&spec.weight.to_le_bytes());
        match &spec.target {
            RewardTarget::Pubkey(pk) => {
                canonical.push(1u8);
                canonical.extend_from_slice(&pay_to_bytes(pk));
            }
            RewardTarget::Handle(norm) => {
                canonical.push(2u8);
                canonical.extend_from_slice(&(norm.len() as u16).to_le_bytes());
                canonical.extend_from_slice(norm.as_bytes());
            }
        }
    }
    domain_hash(REWARD_POLICY_DOMAIN, &[&canonical])
}

/// Owner-authenticated reward routing policy persisted in [`PAY_TO_POLICY_FILE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRewardPolicy {
    pub owner_pubkey: PublicKey,
    pub revision: u64,
    pub targets: Vec<RewardTargetSpec>,
    pub signature_bytes: Vec<u8>,
}

impl SignedRewardPolicy {
    /// Signs a reward policy with the hybrid account keypair derived from `account_seed`
    /// ([`xcr_contracts::keys::account_keypair`]).
    pub fn sign(
        account_seed: &[u8; 32],
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> io::Result<Self> {
        let mut kp = xcr_contracts::keys::account_keypair(account_seed);
        Self::sign_with_keypair(&mut kp, revision, targets)
    }

    /// Signs a reward policy for `network` from a wallet `master_seed`
    /// (`xcr_secrets::network_seed(master_seed, network)`).
    pub fn sign_for_network(
        master_seed: &[u8; 32],
        network: NetworkProfile,
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> io::Result<Self> {
        let net_seed = xcr_secrets::network_seed(master_seed, network);
        Self::sign(&net_seed, revision, targets)
    }

    /// Signs a reward policy using `kp`, normalizing any handle targets and rejecting empty or
    /// zero-weight target lists.
    pub fn sign_with_keypair(
        kp: &mut Keypair,
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> io::Result<Self> {
        if targets.is_empty() || targets.len() > MAX_REWARD_POLICY_TARGETS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reward policy must contain 1..=32 targets",
            ));
        }
        let mut normalized_targets = Vec::with_capacity(targets.len());
        for spec in &targets {
            let Some(clean) = spec.normalized() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "reward policy target has zero weight or invalid @handle.xcr",
                ));
            };
            normalized_targets.push(clean);
        }
        let owner_pubkey = kp.public_key();
        let digest = reward_policy_digest(&owner_pubkey, revision, &normalized_targets);
        let signature_bytes = xcr_contracts::keys::sign_self_contained(kp, digest.as_bytes());
        Ok(Self {
            owner_pubkey,
            revision,
            targets: normalized_targets,
            signature_bytes,
        })
    }

    /// Verifies target invariants and the self-contained post-quantum/hybrid owner signature.
    pub fn verify(&self) -> bool {
        if self.targets.is_empty()
            || self.targets.len() > MAX_REWARD_POLICY_TARGETS
            || self.signature_bytes.is_empty()
            || self.signature_bytes.len() > MAX_REWARD_POLICY_SIG_BYTES
        {
            return false;
        }
        if self
            .targets
            .iter()
            .any(|t| t.weight == 0 || !t.target.is_canonical())
        {
            return false;
        }
        let digest = reward_policy_digest(&self.owner_pubkey, self.revision, &self.targets);
        let owner_addr = self.owner_pubkey.to_address();
        xcr_contracts::handles::verify_handle_sig(
            &self.owner_pubkey,
            &owner_addr,
            &digest,
            &self.signature_bytes,
        )
    }

    /// Deterministically selects the active [`RewardTargetSpec`] for `epoch` using GCD-reduced
    /// smooth weighted round-robin scheduling so `50/50` (`[1, 1]` or `[50, 50]`) alternates
    /// cleanly every single epoch (`epoch % total_weight`).
    pub fn select_target(&self, epoch: EpochId) -> Option<&RewardTargetSpec> {
        if self.targets.is_empty() || self.targets.iter().any(|t| t.weight == 0) {
            return None;
        }
        if self.targets.len() == 1 {
            return self.targets.first();
        }
        let mut g = u64::from(self.targets[0].weight);
        for spec in &self.targets[1..] {
            g = gcd_u64(g, u64::from(spec.weight));
        }
        let g = g.max(1);
        let reduced: Vec<u64> = self
            .targets
            .iter()
            .map(|t| (u64::from(t.weight) / g).max(1))
            .collect();
        let total: u64 = reduced.iter().copied().sum();
        if total == 0 {
            return self.targets.first();
        }
        let slot = epoch.0 % total;
        if total <= MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT {
            let n = reduced.len();
            let mut current = vec![0i64; n];
            let total_i64 = total as i64;
            let mut chosen = 0usize;
            for _ in 0..=slot {
                let mut best_idx = 0usize;
                for i in 0..n {
                    current[i] += reduced[i] as i64;
                    if current[i] > current[best_idx] {
                        best_idx = i;
                    }
                }
                current[best_idx] -= total_i64;
                chosen = best_idx;
            }
            return self.targets.get(chosen);
        }
        let mut acc = 0u64;
        for (idx, &w) in reduced.iter().enumerate() {
            acc += w;
            if slot < acc {
                return self.targets.get(idx);
            }
        }
        self.targets.last()
    }

    /// Serializes this policy into its versioned `XCRPOL01` binary envelope.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.targets.len() * 36 + self.signature_bytes.len());
        out.extend_from_slice(&REWARD_POLICY_MAGIC);
        out.extend_from_slice(&pay_to_bytes(&self.owner_pubkey));
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(&(self.targets.len() as u16).to_le_bytes());
        for spec in &self.targets {
            out.extend_from_slice(&spec.weight.to_le_bytes());
            match &spec.target {
                RewardTarget::Pubkey(pk) => {
                    out.push(1u8);
                    out.extend_from_slice(&pay_to_bytes(pk));
                }
                RewardTarget::Handle(norm) => {
                    out.push(2u8);
                    out.push(norm.len() as u8);
                    out.extend_from_slice(norm.as_bytes());
                }
            }
        }
        out.extend_from_slice(&(self.signature_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signature_bytes);
        out
    }

    /// Decodes and verifies a `XCRPOL01` binary policy envelope.
    pub fn from_bytes(raw: &[u8]) -> io::Result<Self> {
        let bad = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
        if raw.len() < 8 + 33 + 8 + 2 + 4 || raw[..8] != REWARD_POLICY_MAGIC {
            return Err(bad("invalid pay_to.policy header"));
        }
        let mut pos = 8usize;
        let owner_pubkey =
            pay_to_pubkey(&raw[pos..pos + 33]).ok_or_else(|| bad("invalid policy owner key"))?;
        pos += 33;
        let revision = u64::from_le_bytes(
            raw[pos..pos + 8]
                .try_into()
                .map_err(|_| bad("truncated policy revision"))?,
        );
        pos += 8;
        let count = u16::from_le_bytes(
            raw[pos..pos + 2]
                .try_into()
                .map_err(|_| bad("truncated policy target count"))?,
        ) as usize;
        pos += 2;
        if count == 0 || count > MAX_REWARD_POLICY_TARGETS {
            return Err(bad("invalid policy target count"));
        }
        let mut targets = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 3 > raw.len() {
                return Err(bad("truncated policy target"));
            }
            let weight = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            if weight == 0 {
                return Err(bad("policy target weight cannot be zero"));
            }
            let kind = raw[pos + 2];
            pos += 3;
            let target = match kind {
                1 => {
                    if pos + 33 > raw.len() {
                        return Err(bad("truncated policy pubkey target"));
                    }
                    let pk = pay_to_pubkey(&raw[pos..pos + 33])
                        .ok_or_else(|| bad("invalid policy target pubkey"))?;
                    pos += 33;
                    RewardTarget::Pubkey(pk)
                }
                2 => {
                    if pos >= raw.len() {
                        return Err(bad("truncated policy handle length"));
                    }
                    let h_len = raw[pos] as usize;
                    pos += 1;
                    if pos + h_len > raw.len() {
                        return Err(bad("truncated policy handle bytes"));
                    }
                    let text = std::str::from_utf8(&raw[pos..pos + h_len])
                        .map_err(|_| bad("non-utf8 policy handle"))?;
                    pos += h_len;
                    if xcr_contracts::handles::normalize_xcr_handle(text).as_deref() != Some(text) {
                        return Err(bad("non-canonical policy handle"));
                    }
                    RewardTarget::Handle(text.to_owned())
                }
                _ => return Err(bad("unknown policy target variant")),
            };
            targets.push(RewardTargetSpec { target, weight });
        }
        if pos + 4 > raw.len() {
            return Err(bad("truncated policy signature length"));
        }
        let sig_len = u32::from_le_bytes(
            raw[pos..pos + 4]
                .try_into()
                .map_err(|_| bad("truncated policy signature length"))?,
        ) as usize;
        pos += 4;
        if sig_len == 0 || sig_len > MAX_REWARD_POLICY_SIG_BYTES || pos + sig_len != raw.len() {
            return Err(bad("invalid policy signature length"));
        }
        let policy = Self {
            owner_pubkey,
            revision,
            targets,
            signature_bytes: raw[pos..].to_vec(),
        };
        if !policy.verify() {
            return Err(bad("pay_to.policy signature verification failed"));
        }
        Ok(policy)
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Loads and cryptographically verifies `<data_dir>/pay_to.policy`, returning `Ok(None)` when the
/// file is absent.
pub fn load_reward_policy_from_dir(data_dir: &Path) -> io::Result<Option<SignedRewardPolicy>> {
    let path = data_dir.join(PAY_TO_POLICY_FILE);
    let raw = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    SignedRewardPolicy::from_bytes(&raw).map(Some)
}

/// Verifies and persists `policy` to `<data_dir>/pay_to.policy` with owner-only permissions.
///
/// When an existing valid `pay_to.policy` is already on disk, updates are refused with
/// [`io::ErrorKind::PermissionDenied`] unless `policy.owner_pubkey == existing.owner_pubkey` and
/// `policy.revision > existing.revision`.
pub fn save_reward_policy_to_dir(data_dir: &Path, policy: &SignedRewardPolicy) -> io::Result<()> {
    if !policy.verify() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid reward policy or signature",
        ));
    }
    fs::create_dir_all(data_dir)?;
    if let Ok(Some(existing)) = load_reward_policy_from_dir(data_dir) {
        if policy.owner_pubkey != existing.owner_pubkey {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pay_to.policy is owned by another account and cannot be overwritten",
            ));
        }
        if policy.revision <= existing.revision {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pay_to.policy revision must be strictly greater than existing revision",
            ));
        }
    }
    let path = data_dir.join(PAY_TO_POLICY_FILE);
    xcr_secrets::write_owner_only_file(&path, &policy.to_bytes())
}

fn active_ledger_pubkey_for_key(ledger: &PersistentLedger, pk: &PublicKey) -> PublicKey {
    let addr = pk.to_address();
    if let Some(account) = ledger.accounts.get(&addr) {
        account.public_key
    } else if let Some(record) = ledger.key_records.get(&addr) {
        record.active_pubkey
    } else {
        *pk
    }
}

fn resolve_target_in_ledger(
    target: &RewardTarget,
    ledger: &PersistentLedger,
    unsettled_handle_fallback: &PublicKey,
) -> PublicKey {
    match target {
        RewardTarget::Pubkey(pk) => active_ledger_pubkey_for_key(ledger, pk),
        RewardTarget::Handle(norm) => {
            if let Some(handle) = ledger.handles.get(norm) {
                if let Some(account) = ledger.accounts.get(&handle.owner) {
                    account.public_key
                } else if let Some(record) = ledger.key_records.get(&handle.owner) {
                    record.active_pubkey
                } else {
                    handle.owner_pubkey
                }
            } else {
                active_ledger_pubkey_for_key(ledger, unsettled_handle_fallback)
            }
        }
    }
}

/// Resolves the reward account [`PublicKey`] for `epoch` against `data_dir` and `ledger`:
/// 1. Valid [`PAY_TO_POLICY_FILE`] (`SignedRewardPolicy`): selects the epoch's weighted target and
///    resolves `Pubkey` / `@handle.xcr` against `ledger` (falling back to `policy.owner_pubkey`
///    while a handle is not yet settled in `ledger`).
/// 2. Else [`PAY_TO_FILE`]: resolves 33-byte `PublicKey` or UTF-8 `@handle.xcr` against `ledger`
///    (falling back to `fallback_node_pubkey` while a handle is not yet settled).
/// 3. Else `*fallback_node_pubkey` (`node.wallet`).
pub fn resolve_epoch_reward_pubkey(
    data_dir: &Path,
    epoch: EpochId,
    ledger: &PersistentLedger,
    fallback_node_pubkey: &PublicKey,
) -> PublicKey {
    if let Ok(Some(policy)) = load_reward_policy_from_dir(data_dir)
        && let Some(spec) = policy.select_target(epoch)
    {
        return resolve_target_in_ledger(&spec.target, ledger, &policy.owner_pubkey);
    }
    if let Some(target) = read_pay_to_target(data_dir) {
        return resolve_target_in_ledger(&target, ledger, fallback_node_pubkey);
    }
    *fallback_node_pubkey
}

#[cfg(test)]
mod pay_to_tests {
    use super::*;
    use xcr_wal_store::StoredOnchainHandle;

    fn temp_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "xcr_node_reward_policy_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_pay_to_file_roundtrips_and_a_damaged_one_is_refused() {
        let pk = Keypair::from_seed(xcr_contracts::keys::ACCOUNT_SCHEME, [0x41; 32]).public_key();
        let bytes = pay_to_bytes(&pk);
        assert_eq!(pay_to_pubkey(&bytes), Some(pk));
        assert_eq!(pay_to_target(&bytes), Some(RewardTarget::Pubkey(pk)));
        assert_eq!(bytes.len(), 33);
        assert!(pay_to_pubkey(&[]).is_none());
        assert!(pay_to_pubkey(&[0u8; 33]).is_none());
        assert!(pay_to_pubkey(&[0u8; 32]).is_none());
        let mut flipped = bytes;
        flipped[1] ^= 1;
        assert_ne!(pay_to_pubkey(&flipped), Some(pk));

        let handle_bytes = pay_to_handle_bytes("@Alice.XCR").expect("valid handle");
        assert_eq!(handle_bytes, b"@alice.xcr");
        assert!(pay_to_pubkey(&handle_bytes).is_none());
        assert_eq!(
            pay_to_target(&handle_bytes),
            Some(RewardTarget::Handle("alice".to_owned()))
        );
        assert!(pay_to_handle_bytes("ab").is_none());
        assert!(pay_to_target(b"not a valid handle!!").is_none());
    }

    #[test]
    fn load_node_wallet_seed_reads_created_wallet_and_rejects_corrupt_header() {
        let dir = temp_test_dir("wallet_seed");
        assert_eq!(load_node_wallet_seed(&dir).unwrap(), None);

        let created_pk =
            load_or_create_node_wallet_pubkey(&dir, NetworkProfile::LocalDevnet).unwrap();
        let seed = load_node_wallet_seed(&dir)
            .unwrap()
            .expect("node.wallet seed exists");
        let net_seed = xcr_secrets::network_seed(&seed, NetworkProfile::LocalDevnet);
        let derived_pk = xcr_contracts::keys::account_keypair(&net_seed).public_key();
        assert_eq!(derived_pk, created_pk);

        fs::write(dir.join(NODE_WALLET_FILE), b"BADHEAD123").unwrap();
        assert!(load_node_wallet_seed(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_reward_policy_blocks_guest_hijack_and_stale_revisions_while_allowing_owner_updates() {
        let dir = temp_test_dir("policy_guard");
        let owner_seed = [0x11; 32];
        let guest_seed = [0x22; 32];

        assert!(load_reward_policy_from_dir(&dir).unwrap().is_none());
        assert!(SignedRewardPolicy::sign(&owner_seed, 1, Vec::new()).is_err());

        let policy_v1 = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![RewardTargetSpec::handle("@Alice.xcr", 1).unwrap()],
        )
        .unwrap();
        assert!(policy_v1.verify());

        save_reward_policy_to_dir(&dir, &policy_v1).unwrap();
        assert!(xcr_secrets::is_owner_only(&dir.join(PAY_TO_POLICY_FILE)));

        let loaded = load_reward_policy_from_dir(&dir)
            .unwrap()
            .expect("loaded v1 policy");
        assert_eq!(loaded, policy_v1);

        // Guest attempting to overwrite with a higher revision is refused (`PermissionDenied`).
        let guest_hijack = SignedRewardPolicy::sign(
            &guest_seed,
            99,
            vec![RewardTargetSpec::handle("@mallory.xcr", 1).unwrap()],
        )
        .unwrap();
        assert!(guest_hijack.verify());
        let err = save_reward_policy_to_dir(&dir, &guest_hijack).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Same owner attempting replay (`revision == 1`) or rollback (`revision == 0`) is refused.
        for stale_rev in [0u64, 1u64] {
            let stale = SignedRewardPolicy::sign(
                &owner_seed,
                stale_rev,
                vec![RewardTargetSpec::handle("@bob.xcr", 1).unwrap()],
            )
            .unwrap();
            let err = save_reward_policy_to_dir(&dir, &stale).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }

        // Tampered signature is rejected before touching disk.
        let mut tampered = SignedRewardPolicy::sign(
            &owner_seed,
            2,
            vec![RewardTargetSpec::handle("@bob.xcr", 1).unwrap()],
        )
        .unwrap();
        tampered.signature_bytes[10] ^= 0xff;
        assert!(!tampered.verify());
        assert!(save_reward_policy_to_dir(&dir, &tampered).is_err());

        // Legitimate owner update (`revision == 2`) succeeds and persists atomically.
        let policy_v2 = SignedRewardPolicy::sign(
            &owner_seed,
            2,
            vec![
                RewardTargetSpec::handle("@alice.xcr", 1).unwrap(),
                RewardTargetSpec::handle("@bob.xcr", 1).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &policy_v2).unwrap();
        let reloaded = load_reward_policy_from_dir(&dir).unwrap().unwrap();
        assert_eq!(reloaded, policy_v2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_epoch_reward_pubkey_handles_ledger_names_key_rotation_and_weighted_50_50_splits() {
        let dir = temp_test_dir("resolve");
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();

        let fallback_pk = xcr_contracts::keys::account_keypair(&[0x01; 32]).public_key();
        let owner_seed = [0x10; 32];
        let owner_pk = xcr_contracts::keys::account_keypair(&owner_seed).public_key();
        let alice_pk = xcr_contracts::keys::account_keypair(&[0x20; 32]).public_key();
        let alice_rotated_pk = xcr_contracts::keys::account_keypair(&[0x21; 32]).public_key();
        let bob_pk = xcr_contracts::keys::account_keypair(&[0x30; 32]).public_key();

        // 1. Default fallback when neither `pay_to.policy` nor `pay_to.pub` exists.
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            fallback_pk
        );

        // 2. `pay_to.pub` with `@alice.xcr` falls back to `fallback_pk` before handle registration,
        // then resolves to Alice's ledger account key (and follows key rotation!).
        fs::write(
            dir.join(PAY_TO_FILE),
            pay_to_handle_bytes("@alice.xcr").unwrap(),
        )
        .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            fallback_pk
        );

        let alice_addr = alice_pk.to_address();
        ledger
            .append(WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertHandle {
                tx_id: Hash32([0xaa; 32]),
                handle: StoredOnchainHandle {
                    name: "alice".to_owned(),
                    owner: alice_addr,
                    owner_pubkey: alice_pk,
                    stealth_uri: "address/private:alice".to_owned(),
                    owner_since_epoch: 0,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_pk
        );

        // Simulate rotated spend key on Alice's account in the ledger.
        ledger
            .append(WalRecord::UpsertAccount {
                address: alice_addr,
                public_key: alice_rotated_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_rotated_pk
        );

        // Direct `Pubkey(alice_pk)` in `pay_to.pub` also follows Alice's rotated account key.
        fs::write(dir.join(PAY_TO_FILE), pay_to_bytes(&alice_pk)).unwrap();
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_rotated_pk
        );

        // 3. `SignedRewardPolicy` overrides `pay_to.pub` and alternates 50/50 `[50, 50]` cleanly
        // every epoch (`0, 1, 2, 3`), falling back to `policy.owner_pubkey` while `@bob.xcr` is
        // not yet settled and switching to `bob_pk` as soon as `@bob.xcr` is registered.
        let split_policy = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![
                RewardTargetSpec::handle("@alice.xcr", 50).unwrap(),
                RewardTargetSpec::handle("@bob.xcr", 50).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &split_policy).unwrap();

        // `@bob.xcr` unsettled -> odd epochs fall back to `owner_pk`.
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(0), &ledger, &fallback_pk),
            alice_rotated_pk
        );
        assert_eq!(
            resolve_epoch_reward_pubkey(&dir, EpochId(1), &ledger, &fallback_pk),
            owner_pk
        );

        // Register `@bob.xcr` in the ledger -> odd epochs immediately pay `bob_pk`.
        let bob_addr = bob_pk.to_address();
        ledger
            .append(WalRecord::UpsertAccount {
                address: bob_addr,
                public_key: bob_pk,
                state: AccountState::new(Amount::ZERO, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertHandle {
                tx_id: Hash32([0xbb; 32]),
                handle: StoredOnchainHandle {
                    name: "bob".to_owned(),
                    owner: bob_addr,
                    owner_pubkey: bob_pk,
                    stealth_uri: "address/private:bob".to_owned(),
                    owner_since_epoch: 1,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        for ep in 0..8u64 {
            let expected = if ep % 2 == 0 {
                alice_rotated_pk
            } else {
                bob_pk
            };
            assert_eq!(
                resolve_epoch_reward_pubkey(&dir, EpochId(ep), &ledger, &fallback_pk),
                expected,
                "50/50 split must alternate at epoch {ep}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_node_state_hot_reloads_reward_policy_and_absorbs_resolved_seeds() {
        let dir = temp_test_dir("hot_reload");
        let cfg = MeshPeerConfig {
            network: NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            // Non-empty initial seed puts the node in `awaiting_initial_sync = true` so no Epoch-0
            // share is committed before we test live hot-reload.
            seed_peers: vec!["127.0.0.1:19501".parse().unwrap()],
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        };
        let mut node = build_mesh_node_state(cfg, None).unwrap();
        assert_eq!(node.local_reward_pk, node.fallback_node_pubkey);

        // Hot-write `pay_to.pub` while node is live -> `refresh_reward_pubkey` switches live!
        let wallet_pk = xcr_contracts::keys::account_keypair(&[0x55; 32]).public_key();
        fs::write(dir.join(PAY_TO_FILE), pay_to_bytes(&wallet_pk)).unwrap();
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.local_reward_pk, wallet_pk);

        // Hot-write a 50/50 `SignedRewardPolicy` -> switches live and rotates across epochs!
        let owner_seed = [0x66; 32];
        let alice_pk = xcr_contracts::keys::account_keypair(&[0x77; 32]).public_key();
        let bob_pk = xcr_contracts::keys::account_keypair(&[0x88; 32]).public_key();
        let policy = SignedRewardPolicy::sign(
            &owner_seed,
            1,
            vec![
                RewardTargetSpec::pubkey(alice_pk, 1).unwrap(),
                RewardTargetSpec::pubkey(bob_pk, 1).unwrap(),
            ],
        )
        .unwrap();
        save_reward_policy_to_dir(&dir, &policy).unwrap();

        node.active_epoch = EpochId(0);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.local_reward_pk, alice_pk);

        node.active_epoch = EpochId(1);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.local_reward_pk, bob_pk);

        node.active_epoch = EpochId(2);
        assert!(node.refresh_reward_pubkey());
        assert_eq!(node.local_reward_pk, alice_pk);

        // Background peer discovery self-healing merges newly discovered peer endpoints without duplicates.
        let new_seed: SocketAddr = "127.0.0.1:19502".parse().unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(vec![new_seed, node.actual_bind]).unwrap();
        node.peer_discovery_rx = Some(rx);
        node.last_peer_discovery_refresh = Some(Instant::now());
        node.poll_peer_discovery_refresh();
        assert!(node.cfg.seed_peers.contains(&new_seed));
        assert!(node.known_targets.contains(&new_seed));
        assert!(!node.cfg.seed_peers.contains(&node.actual_bind));

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }
}
