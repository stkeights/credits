// SPDX-License-Identifier: AGPL-3.0-only
//! Cohesive `WalletSessionService` facade over [`xcr_wallet::WalletVault`] and
//! [`xcr_wallet::WalletSession`] providing explicit [`NetworkProfile`] scoping, type-enforced
//! duress (`SlotRole::Decoy`) sidecar isolation, automatic rotated `SLH-DSA-256s` account
//! resolution, exhaustive `SidecarKind::ALL` cleanup, and unified `xcr_p2p::RpcTransport`
//! bounded-patience RPC calls.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_crypto::custody_codecs::sidecars::decode_account_binding;
use xcr_p2p::{ContractWaitPolicy, NodeRpcRequest, NodeRpcResponse, RpcTransport};
use xcr_primitives::Address;
use xcr_sdk::{RotatedAccountBinding, SlotRole, ZeroizingPassphrase, ZeroizingSeed};
use xcr_wallet::{ActiveAccount, SidecarKind, WalletFile, WalletSession, WalletVault};

use crate::passphrase::{PIN_REFUSED, parse_unlock_secret};
use crate::profiles::{active_wallet_path, claimed_handle_path, pending_handle_path};

/// Scoped RAII guard restoring `xcr_wallet::cli_network()` upon drop (including unwind) for the
/// subset of legacy `xcr-wallet` `cli_*` functions in `xcr-core` that still read `cli_network()`.
struct ScopedLegacyNetworkGuard {
    prev: NetworkProfile,
}

impl Drop for ScopedLegacyNetworkGuard {
    fn drop(&mut self) {
        xcr_wallet::set_cli_network(self.prev);
    }
}

/// Cohesive console wallet service bound to an explicit wallet path and [`NetworkProfile`],
/// delegating custody, sidecar lifecycle, rotated-account signing, stealth sync, and shielded-pool
/// operations through [`WalletVault`] and [`WalletSession`].
#[derive(Clone, Debug)]
pub struct WalletSessionService {
    wallet_path: PathBuf,
    network: NetworkProfile,
}

impl WalletSessionService {
    /// Builds a [`WalletSessionService`] for the active profile and network of `layout`.
    pub fn for_layout(layout: &Layout) -> Self {
        Self {
            wallet_path: active_wallet_path(layout),
            network: layout.network_profile(),
        }
    }

    /// Builds a [`WalletSessionService`] targeting an explicit `wallet_path` and `network`.
    pub fn new(wallet_path: impl Into<PathBuf>, network: NetworkProfile) -> Self {
        Self {
            wallet_path: wallet_path.into(),
            network,
        }
    }

    #[inline]
    pub fn wallet_path(&self) -> &Path {
        &self.wallet_path
    }

    #[inline]
    pub const fn network(&self) -> NetworkProfile {
        self.network
    }

    /// Builds a [`WalletVault`] bound to this service's explicit `wallet_path`, `pin`, and
    /// `network`.
    pub fn vault(&self, pin: &ZeroizingPassphrase) -> WalletVault {
        WalletVault::new(
            WalletFile::with_passphrase(&self.wallet_path, pin.clone()),
            self.network,
        )
    }

    /// Builds an unsealed [`WalletVault`] handle for sidecar path / wipe operations that do not
    /// require Argon2id unlocking.
    pub fn vault_unsealed(&self) -> WalletVault {
        WalletVault::from_path(&self.wallet_path, self.network)
    }

    /// Unlocks the wallet once via [`WalletVault::unlock`] on `self.network`, returning a
    /// role-scoped [`WalletSession`] with rotated [`ActiveAccount`] binding loaded inside
    /// `SidecarScope::Primary` or `SidecarScope::Decoy` (zero global `cli_network` mutation).
    pub fn unlock(&self, pin: &ZeroizingPassphrase) -> Result<WalletSession, String> {
        if crate::watch_only::is_wallet_path_watch_only(&self.wallet_path) {
            return Err(
                "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                    .to_owned(),
            );
        }
        if fs::symlink_metadata(&self.wallet_path).is_err() {
            return Err("No wallet yet.".to_owned());
        }
        if parse_unlock_secret(pin.as_str()).is_err() {
            return Err(PIN_REFUSED.to_owned());
        }
        self.vault(pin).unlock().map_err(|_| PIN_REFUSED.to_owned())
    }

    /// Constructs a [`WalletSession`] from a pre-unlocked `master_seed` and [`SlotRole`] with ZERO
    /// Argon2id derivations and ZERO global `cli_network` mutation.
    pub fn session_from_master_seed(
        &self,
        master_seed: &ZeroizingSeed,
        role: SlotRole,
    ) -> WalletSession {
        let net_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), self.network);
        WalletSession::from_network_seed(
            *net_seed.as_bytes(),
            self.network,
            Some(self.wallet_path.clone()),
            role,
        )
    }

    /// Constructs a [`WalletSession`] from an already-derived network seed and [`SlotRole`].
    ///
    /// When `disk_backed` is `false`, sidecar reads/writes never mutate on-disk cursor files while
    /// still honoring any non-decoy rotated `XCRABND1` `.accountbinding` in memory, propagating
    /// any binding-load error cleanly (`MD-23`).
    pub fn session_from_network_seed(
        &self,
        net_seed: &[u8; 32],
        role: SlotRole,
        disk_backed: bool,
    ) -> io::Result<WalletSession> {
        if disk_backed {
            return Ok(WalletSession::from_network_seed(
                *net_seed,
                self.network,
                Some(self.wallet_path.clone()),
                role,
            ));
        }
        let mut session = WalletSession::from_network_seed(*net_seed, self.network, None, role);
        if let Some(binding) = self.load_account_binding_for_role(role) {
            session.save_account_binding(&binding)?;
        }
        Ok(session)
    }

    /// Loads any authenticated `XCRABND1` `.accountbinding` for `self.network` directly via
    /// `xcr_crypto::custody_codecs::sidecars::decode_account_binding` without mutating global
    /// `cli_network` or leaking primary bindings under `SlotRole::Decoy`.
    pub fn load_account_binding_for_role(&self, role: SlotRole) -> Option<RotatedAccountBinding> {
        if role.is_decoy() || crate::watch_only::is_wallet_path_watch_only(&self.wallet_path) {
            return None;
        }
        let path = SidecarKind::AccountBinding.path_for(&self.wallet_path, self.network);
        let raw = xcr_secrets::read_owner_only_file(&path).ok()?;
        let rec = decode_account_binding(&raw)?;
        Some(RotatedAccountBinding {
            account_address: rec.account_address,
            active_scheme: rec.active_scheme,
            generation: rec.generation,
        })
    }

    /// Resolves the active signing [`ActiveAccount`] (`SLH-DSA-256s` / `HybridMlDsa87` / `SlhDsa` /
    /// `Hybrid65`) for `net_seed` and `role` on `self.network` (zero global `cli_network` mutation).
    pub fn active_account_for_seed(&self, net_seed: &[u8; 32], role: SlotRole) -> ActiveAccount {
        WalletSession::from_network_seed(
            *net_seed,
            self.network,
            Some(self.wallet_path.clone()),
            role,
        )
        .active_account()
    }

    /// Resolves the canonical on-chain `Account` [`Address`] for `net_seed` and `role` on
    /// `self.network`, honoring rotated `.accountbinding` strictly for non-decoy sessions.
    pub fn active_account_address_for_seed(&self, net_seed: &[u8; 32], role: SlotRole) -> Address {
        self.active_account_for_seed(net_seed, role).address
    }

    /// Exhaustively removes all 32 [`SidecarKind::ALL`] sidecars (plus rolling `.seg.*`, `.lock`,
    /// and `.v*.bak` companions) for `self.network` via [`WalletVault::wipe_all_sidecars`].
    pub fn wipe_all_sidecars(&self) -> io::Result<usize> {
        self.vault_unsealed().wipe_all_sidecars()
    }

    /// Exhaustively removes all 32 [`SidecarKind::ALL`] sidecars across EVERY [`NetworkProfile`]
    /// (`Mainnet`, `TestnetBeta`, `LocalDevnet`) via [`WalletVault::wipe_all_sidecars_at`] plus
    /// console-specific handle sidecars (`.pending_handle`, `.claimed_handle`,
    /// `.pending_handle_op`) when replacing or restoring a wallet seed file (`HI-34`).
    pub fn wipe_all_sidecars_all_networks(&self) -> io::Result<usize> {
        let mut total = WalletVault::wipe_all_sidecars_at(&self.wallet_path)?;
        for net in [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ] {
            let pending_op =
                xcr_wallet::sidecar_path_for_network(&self.wallet_path, net, "pending_handle_op");
            match fs::remove_file(&pending_op) {
                Ok(()) => total += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        for console_sidecar in [
            pending_handle_path(&self.wallet_path),
            claimed_handle_path(&self.wallet_path),
        ] {
            match fs::remove_file(&console_sidecar) {
                Ok(()) => total += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    /// Layout-aware exhaustive wipe removing both [`Self::wipe_all_sidecars_all_networks`] AND
    /// the profile's isolated state directory `wallets/state/<slug>` (old atomic-swap secrets,
    /// expectations, and offline allowance books; `HI-34`).
    pub fn wipe_all_sidecars_and_profile_state(
        &self,
        layout: &Layout,
        slug: &str,
    ) -> io::Result<usize> {
        let mut total = self.wipe_all_sidecars_all_networks()?;
        if crate::profiles::wipe_profile_state_dir(layout, slug)? {
            total += 1;
        }
        Ok(total)
    }

    /// Resets the persisted stealth scan cursor (`.stealthcursor` & `.stealthpending`) for
    /// `self.network` via [`SidecarKind::remove_at`]. No-op under `SlotRole::Decoy` so primary
    /// sidecars are never touched.
    pub fn reset_stealth_cursor(&self, role: SlotRole) -> Result<(), String> {
        if role.is_decoy() {
            return Ok(());
        }
        SidecarKind::StealthCursor
            .remove_at(&self.wallet_path, self.network)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        SidecarKind::StealthPending
            .remove_at(&self.wallet_path, self.network)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        Ok(())
    }

    /// Executes a bounded-patience UDP RPC call strictly through [`xcr_p2p::RpcTransport`] with
    /// [`ContractWaitPolicy::bounded`] (zero duplicate UDP RPC client code).
    pub fn rpc_call_bounded(
        node_addr: SocketAddr,
        request: &NodeRpcRequest,
        max_wait: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let mut transport = RpcTransport::single(node_addr, ContractWaitPolicy::bounded(max_wait));
        transport.call(request)
    }

    /// Internal scoped compatibility bridge ONLY for legacy `xcr-wallet` `cli_*` helpers in
    /// read-only `xcr-core` that still read `xcr_wallet::cli_network()` internally.
    ///
    /// Restores the prior `cli_network()` unconditionally via RAII `Drop` (even on unwind).
    /// All paths supported by `WalletVault`, `WalletSession`, `StealthSyncEngine`,
    /// `ShieldedPoolEngine`, or explicit `NetworkProfile` parameters bypass this completely.
    pub(crate) fn run_legacy_cli<T>(&self, f: impl FnOnce() -> T) -> T {
        Self::run_legacy_cli_for_network(self.network, f)
    }

    /// Network-parameterized form of [`Self::run_legacy_cli`] for wallet-less legacy helpers.
    pub(crate) fn run_legacy_cli_for_network<T>(
        network: NetworkProfile,
        f: impl FnOnce() -> T,
    ) -> T {
        static LEGACY_CLI_NET_MUTEX: Mutex<()> = Mutex::new(());
        let _lock = LEGACY_CLI_NET_MUTEX
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let prev = xcr_wallet::cli_network();
        let _restore = ScopedLegacyNetworkGuard { prev };
        xcr_wallet::set_cli_network(network);
        f()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;
    use xcr_crypto::SignatureScheme;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::Hash32;

    #[test]
    fn session_service_isolates_networks_decoy_and_honors_rotated_slh_dsa_256s_binding() {
        let tmp = TempLayout::new("session-svc-isolation");
        let layout = &tmp.layout;
        let real_pass = "session-svc-real-99";
        let decoy_pass = "session-svc-decoy-88";
        let _w = crate::ops::create_wallet(layout, real_pass, false).expect("create wallet");
        let wallet_path = active_wallet_path(layout);

        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pass,
            Some(&decoy_words),
        )
        .expect("install duress decoy slot");

        let real_pin = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());

        let svc_test = WalletSessionService::new(&wallet_path, NetworkProfile::TestnetBeta);
        let svc_main = WalletSessionService::new(&wallet_path, NetworkProfile::Mainnet);

        let mut s_test = svc_test.unlock(&real_pin).expect("unlock testnet");
        let s_main = svc_main.unlock(&real_pin).expect("unlock mainnet");
        assert_ne!(s_test.network_seed(), s_main.network_seed());
        assert_ne!(s_test.account_address(), s_main.account_address());

        // Persist rotated SLH-DSA-256s binding on Testnet only:
        let test_addr = s_test.account_address();
        let binding = RotatedAccountBinding {
            account_address: test_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        s_test
            .save_account_binding(&binding)
            .expect("save rotated binding");

        // Primary Testnet sees SLH-DSA-256s; Mainnet stays unrotated; Decoy sees NONE!
        assert_eq!(
            svc_test.load_account_binding_for_role(SlotRole::Guarded),
            Some(binding)
        );
        assert_eq!(
            svc_main.load_account_binding_for_role(SlotRole::Guarded),
            None
        );
        assert_eq!(
            svc_test.load_account_binding_for_role(SlotRole::Decoy),
            None
        );

        let s_decoy = svc_test.unlock(&decoy_pin).expect("unlock decoy");
        assert!(s_decoy.is_decoy());
        assert_ne!(s_decoy.account_address(), test_addr);
        assert_eq!(
            s_decoy.active_account().scheme(),
            SignatureScheme::HybridSchnorr25519MlDsa65
        );
    }

    #[test]
    fn session_service_wipe_all_sidecars_removes_all_sidecar_families() {
        let tmp = TempLayout::new("session-svc-wipe-all");
        let layout = &tmp.layout;
        let _w = crate::ops::create_wallet(layout, "wipe-all-pass-99", false).unwrap();
        let wallet_path = active_wallet_path(layout);
        let svc = WalletSessionService::new(&wallet_path, NetworkProfile::TestnetBeta);

        // Seed representative sidecars across regular, segmented, directory, and console files:
        let binding_p =
            SidecarKind::AccountBinding.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let cursor_p =
            SidecarKind::StealthCursor.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let pending_p =
            SidecarKind::StealthPending.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let rootpin_p = SidecarKind::RootPin.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let copilot_p = SidecarKind::Copilot.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let hist_p = SidecarKind::History.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let hist_seg = PathBuf::from(format!("{}.seg.000000", hist_p.display()));
        let fors_dir = SidecarKind::ForsLeaves.path_for(&wallet_path, NetworkProfile::TestnetBeta);
        let main_cursor =
            SidecarKind::StealthCursor.path_for(&wallet_path, NetworkProfile::Mainnet);
        let claimed_h = claimed_handle_path(&wallet_path);

        for f in [
            &binding_p,
            &cursor_p,
            &pending_p,
            &rootpin_p,
            &copilot_p,
            &hist_p,
            &hist_seg,
            &main_cursor,
            &claimed_h,
        ] {
            xcr_secrets::write_owner_only_file(f, b"fixture").unwrap();
            assert!(f.exists());
        }
        xcr_secrets::ensure_owner_only_dir(&fors_dir).unwrap();
        xcr_secrets::write_owner_only_file(&fors_dir.join("leaf0"), b"used").unwrap();
        assert!(fors_dir.is_dir());

        let removed = svc
            .wipe_all_sidecars_all_networks()
            .expect("wipe all sidecars");
        assert!(removed >= 10, "expected >= 10 removed, got {removed}");
        for f in [
            &binding_p,
            &cursor_p,
            &pending_p,
            &rootpin_p,
            &copilot_p,
            &hist_p,
            &hist_seg,
            &main_cursor,
            &claimed_h,
        ] {
            assert!(!f.exists(), "sidecar leaked: {}", f.display());
        }
        assert!(!fors_dir.exists(), "fors-leaves dir leaked");
    }

    #[test]
    fn rpc_call_bounded_delegates_to_xcr_p2p_rpc_transport_and_rejects_spoofed_pending() {
        let mut server = DatagramEndpoint::bind_loopback(0xc11e_00f9, Duration::from_millis(100))
            .expect("bind mock server");
        let addr = server.local_addr();
        let srv = std::thread::spawn(move || {
            if let Ok((src, pkt)) = server.recv_packet() {
                let req = NodeRpcRequest::decode(&pkt.frame.payload).expect("decode req");
                assert!(matches!(req, NodeRpcRequest::GetStatus));
                let forged = NodeRpcResponse::ContractPending {
                    op_id: Hash32::from_bytes([0x42; 32]),
                    retry_after_ms: 50,
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &forged.encode());
            }
        });
        let err = WalletSessionService::rpc_call_bounded(
            addr,
            &NodeRpcRequest::GetStatus,
            Duration::from_secs(1),
        )
        .expect_err("read-only GetStatus must reject ContractPending via RpcTransport");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        srv.join().unwrap();
    }
}
