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

//! Deep Module 6 (`ShieldedPoolEngine`): explicit-network, rotated-account, decoy-isolated
//! shielded-pool wallet engine decomposed cleanly out of `pq_wallet.rs`.
//!
//! Encapsulates:
//! - Explicit [`NetworkProfile`] & [`ChainDomain`] (zero reliance on process-global `cli_network()`).
//! - Role-scoped `.poolcache` path (via [`crate::vault_session::WalletSession`]) so `SlotRole::Decoy`
//!   never reads or overwrites the primary wallet's shielded scan cache.
//! - Authenticated rotated [`ActiveAccount`] signing for `shield()` deposits (`SLH-DSA-256s` `0x07`,
//!   `HybridMlDsa87`, `SlhDsa`, `Hybrid65`) with consensus `pq_pool_weight_min_fee_bits` fee scaling.
//! - End-to-end wiring for `LegacySweep`, `SubmitEraMigrationRevival`, `SubmitEmergencyPoolExit`,
//!   `SubmitHolderSignal` (tag `219`), Proof of Innocence (`InnocentPayment`), batched `2 -> 1`
//!   consolidation, and strict RNS-BFV `b"XOMR"` Oblivious Message Retrieval (`C-C10`).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;
use xcr_crypto::omr::{
    DetectionKey, OmrError, OmrParams, OmrSecretKey, PvwClueKey, RecoveredMessage,
};
use xcr_crypto::wallet_derivation::{format_pool_fvk_uri, format_pool_ivk_uri};
use xcr_p2p::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_p2p::{ContractWaitPolicy, FnRpcObserver, RpcEvent, RpcTransport};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_sdk::{RotatedAccountBinding, ZeroizingSeed};
use xcr_stark::rpo::Digest;
use xcr_stark_circuits::association_set_proof::CleanSet;
use xcr_stark_circuits::pool::{
    EmergencyExitProof, EmergencyExitStatement, FullViewingKey, IncomingViewingKey, Note,
    SpendingKey, digest_from_bytes,
};
use xcr_stark_circuits::pool_air::{EraMigrationRevivalProof, EraMigrationRevivalStatement};
use xcr_stark_circuits::pool_tx::{PoolTx, address_to_uri};

use crate::polls::{
    BuiltHolderSignal, cli_build_holder_signal_with_seed, cli_get_holder_tally,
    cli_get_holder_tally_for_version, cli_submit_holder_signal,
};
use crate::pq_wallet::{
    ConsolidationBatchReport, EmergencyPoolExitRequest, EraMigrationRevivalRequest,
    InnocentPayment, OmrChunkedDigestFetch, OmrChunkedHintSubmission, OmrDigestFetch,
    OmrHintSubmission, PoolScanOptions, PoolView, accept_innocent_payment,
    build_emergency_pool_exit_request, build_era_migration_revival_request, build_innocent_payment,
    build_pool_tx_with_weight_fee, build_shield_tx_for_chain, build_spend_tx_for_key,
    cli_fetch_omr_digest_chunked, cli_fetch_omr_digest_chunked_with_transport,
    cli_pool_base_fee_bits, cli_pool_min_fee_bits_for_len, cli_submit_omr_hint_chunked,
    cli_submit_omr_hint_chunked_with_transport, consolidate_notes_batched_for_key,
    consolidate_until_covered_for_key, derive_omr_keys, ensure_view_witnesses_at_cache,
    fetch_omr_digest, legacy_sweep_for_chain, pool_spending_key, recover_omr_digest,
    scan_pool_with_options, submit, submit_omr_clue_key, submit_omr_detection_key,
};
use crate::vault_session::{ActiveAccount, SidecarKind, WalletSession};

const ENGINE_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

fn transport_call_observed(
    transport: &mut RpcTransport,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    let mut responded = transport.endpoints().first().copied();
    let mut obs = FnRpcObserver(|ev: RpcEvent<'_>| {
        if let RpcEvent::Succeeded { endpoint, .. } = ev {
            responded = Some(endpoint);
        }
    });
    let policy = transport.policy();
    let resp = transport.call_with_policy_and_observer(req, policy, &mut obs)?;
    if let Some(ep) = responded {
        crate::silent_sos::observe(ep, req, &resp);
    }
    Ok(resp)
}

fn engine_rpc_call(node_addr: SocketAddr, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
    let mut transport = RpcTransport::single(
        node_addr,
        ContractWaitPolicy::full_confirm(ENGINE_RPC_TIMEOUT),
    );
    transport_call_observed(&mut transport, req)
}

/// Cohesive shielded-pool engine bound to an explicit [`NetworkProfile`], network-scoped seed,
/// authenticated [`RotatedAccountBinding`], and optional role-scoped `.poolcache` path.
pub struct ShieldedPoolEngine {
    network: NetworkProfile,
    chain: ChainDomain,
    network_seed: ZeroizingSeed,
    spending_key: SpendingKey,
    binding: Option<RotatedAccountBinding>,
    cache_path: Option<PathBuf>,
}

impl std::fmt::Debug for ShieldedPoolEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedPoolEngine")
            .field("network", &self.network)
            .field("binding", &self.binding)
            .field("cache_path", &self.cache_path)
            .finish_non_exhaustive()
    }
}

impl ShieldedPoolEngine {
    /// Constructs a [`ShieldedPoolEngine`] bound to `session`'s explicit [`NetworkProfile`],
    /// authenticated [`ActiveAccount`] binding, and type-enforced [`SidecarKind::PoolScanCache`]
    /// path (isolated when `session.is_decoy()`).
    pub fn from_session(session: &WalletSession) -> Self {
        let active = session.active_account();
        Self::from_network_seed(
            session.network_seed(),
            session.network(),
            session.sidecar_path(SidecarKind::PoolScanCache),
            Some(active.binding),
        )
    }

    /// Constructs a [`ShieldedPoolEngine`] directly from a network-scoped seed, explicit
    /// [`NetworkProfile`], optional encrypted `.poolcache` path, and optional rotated binding.
    pub fn from_network_seed(
        network_seed: &[u8; 32],
        network: NetworkProfile,
        cache_path: Option<PathBuf>,
        binding: Option<RotatedAccountBinding>,
    ) -> Self {
        let spending_key = pool_spending_key(network_seed);
        Self {
            network,
            chain: network.chain_domain(),
            network_seed: ZeroizingSeed::new(*network_seed),
            spending_key,
            binding,
            cache_path,
        }
    }

    #[inline]
    pub const fn network(&self) -> NetworkProfile {
        self.network
    }

    #[inline]
    pub const fn chain_domain(&self) -> &ChainDomain {
        &self.chain
    }

    #[inline]
    pub fn spending_key(&self) -> &SpendingKey {
        &self.spending_key
    }

    #[inline]
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        self.spending_key.incoming_viewing_key()
    }

    #[inline]
    pub fn full_viewing_key(&self) -> FullViewingKey {
        self.spending_key.full_viewing_key()
    }

    #[inline]
    pub fn cache_path(&self) -> Option<&Path> {
        self.cache_path.as_deref()
    }

    /// Returns the active transparent Account signing identity (honoring any rotated `SLH-DSA-256s`
    /// / `HybridMlDsa87` / `SlhDsa` `.accountbinding` from the owning session).
    pub fn active_account(&self) -> ActiveAccount {
        if let Some(binding) = self.binding
            && let Some(keypair) = xcr_sdk::account_keypair_for_scheme(
                self.network_seed.as_bytes(),
                binding.active_scheme,
            )
        {
            return ActiveAccount {
                address: binding.account_address,
                keypair,
                binding,
            };
        }
        let keypair = xcr_sdk::account_keypair(self.network_seed.as_bytes());
        let address = keypair.address();
        let binding = RotatedAccountBinding::from_key_record(address, None);
        ActiveAccount {
            address,
            keypair,
            binding,
        }
    }

    /// Canonical V2 diversified `address/shielded:...` URI.
    pub fn shielded_address_uri(&self) -> String {
        address_to_uri(&self.spending_key.tagged_address())
    }

    /// Canonical `xcrivk1_...` incoming viewing key URI.
    pub fn ivk_uri(&self) -> String {
        format_pool_ivk_uri(&self.spending_key.incoming_viewing_key().to_bytes())
    }

    /// Canonical `xcrfvk1_...` full viewing key URI.
    pub fn fvk_uri(&self) -> String {
        format_pool_fvk_uri(&self.spending_key.full_viewing_key().to_bytes())
    }

    /// Exports `(account_address, xcrlegacy1_...)` for estate `LegacySweep` execution.
    pub fn legacy_sweep_key_uri(&self) -> (Address, String) {
        let acct = self.active_account();
        (acct.address, self.spending_key.legacy_sweep_key().to_uri())
    }

    /// Scans the shielded pool with standard options using `self.cache_path`.
    pub fn scan(&self, node_addr: SocketAddr) -> io::Result<PoolView> {
        self.scan_with_options(node_addr, &PoolScanOptions::standard())
    }

    /// Scans the shielded pool with explicit [`PoolScanOptions`].
    pub fn scan_with_options(
        &self,
        node_addr: SocketAddr,
        options: &PoolScanOptions,
    ) -> io::Result<PoolView> {
        scan_pool_with_options(
            node_addr,
            &self.spending_key.incoming_viewing_key(),
            Some(&self.spending_key.nk),
            self.cache_path.as_deref(),
            options,
        )
    }

    /// Builds a shielded deposit (`Deposit`) signed by `self.active_account()` (automatically
    /// supporting rotated `SLH-DSA-256s` accounts!) bound explicitly to `self.chain`.
    pub fn build_shield_tx(&self, amount: Amount, fee: Amount, root: Digest) -> io::Result<PoolTx> {
        let mut acct = self.active_account();
        build_shield_tx_for_chain(
            &self.chain,
            &self.spending_key,
            acct.address,
            &mut acct.keypair,
            amount,
            fee,
            root,
        )
    }

    /// Scans, builds (sizing fees with `pq_pool_weight_min_fee_bits` + live pool fee market), and
    /// submits a shielded deposit from `self.active_account()` into this engine's shielded notes.
    pub fn shield(
        &self,
        amount: Amount,
        fee: Amount,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        let view = self.scan(node_addr)?;
        let base_fee_bits = cli_pool_base_fee_bits(node_addr);
        let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
            self.build_shield_tx(amount, eff_fee, view.tree.root())
        })?;
        submit(node_addr, &tx)
    }

    /// Sends `amount` privately to `to` (`address/shielded:...`), auto-consolidating notes if
    /// needed and enforcing the new-recipient shield.
    pub fn send(
        &self,
        to: &str,
        amount: Amount,
        memo: &str,
        fee: Amount,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        let shield_to = crate::recipient_shield::ShieldTo::text(to);
        crate::recipient_shield::gate(self.network_seed.as_bytes(), &shield_to, amount)?;
        let base_fee_bits = cli_pool_base_fee_bits(node_addr);
        let est_fee_bits = fee
            .bits()
            .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
        let est_fee = Amount::from_bits(est_fee_bits);
        let need = amount.bits().saturating_add(est_fee_bits);
        let view = consolidate_until_covered_for_key(
            &self.chain,
            &self.spending_key,
            self.cache_path.as_deref(),
            need,
            est_fee,
            node_addr,
        )?;
        let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
            build_spend_tx_for_key(
                &self.chain,
                &self.spending_key,
                &view,
                Some((to, amount, memo.as_bytes())),
                None,
                eff_fee,
            )
        })?;
        let resp = submit(node_addr, &tx)?;
        if matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ) {
            crate::recipient_shield::remember_paid(self.network_seed.as_bytes(), &shield_to)?;
        }
        Ok(resp)
    }

    /// Unshields `amount` to transparent account `to`, auto-consolidating notes and enforcing the
    /// new-recipient shield whenever `to != self.active_account().address`.
    pub fn unshield(
        &self,
        to: Address,
        amount: Amount,
        fee: Amount,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        let self_addr = self.active_account().address;
        let shield_to = crate::recipient_shield::ShieldTo {
            text: None,
            private: None,
            address: Some(to),
        };
        if to != self_addr {
            crate::recipient_shield::gate(self.network_seed.as_bytes(), &shield_to, amount)?;
        }
        let base_fee_bits = cli_pool_base_fee_bits(node_addr);
        let est_fee_bits = fee
            .bits()
            .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
        let est_fee = Amount::from_bits(est_fee_bits);
        let need = amount.bits().saturating_add(est_fee_bits);
        let view = consolidate_until_covered_for_key(
            &self.chain,
            &self.spending_key,
            self.cache_path.as_deref(),
            need,
            est_fee,
            node_addr,
        )?;
        let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
            build_spend_tx_for_key(
                &self.chain,
                &self.spending_key,
                &view,
                None,
                Some((to, amount)),
                eff_fee,
            )
        })?;
        let resp = submit(node_addr, &tx)?;
        if to != self_addr
            && matches!(
                resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
        {
            crate::recipient_shield::remember_paid(self.network_seed.as_bytes(), &shield_to)?;
        }
        Ok(resp)
    }

    /// Builds an unsubmitted [`InnocentPayment`] (Proof of Innocence) bound to `self.chain`.
    pub fn pay_innocent(
        &self,
        to: &str,
        amount: Amount,
        memo: &str,
        fee: Amount,
        clean_set: &[u8],
        node_addr: SocketAddr,
    ) -> io::Result<InnocentPayment> {
        let clean = CleanSet::from_bytes(clean_set)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "malformed clean set"))?;
        crate::recipient_shield::gate(
            self.network_seed.as_bytes(),
            &crate::recipient_shield::ShieldTo::text(to),
            amount,
        )?;
        let view = self.scan(node_addr)?;
        let view = ensure_view_witnesses_at_cache(
            self.cache_path.as_deref(),
            node_addr,
            &self.spending_key.incoming_viewing_key(),
            Some(&self.spending_key.nk),
            view,
        )?;
        build_innocent_payment(
            &self.chain,
            &self.spending_key,
            &view,
            to,
            amount,
            memo.as_bytes(),
            fee,
            &clean,
        )
    }

    /// Verifies and submits an incoming [`InnocentPayment`] against `accepted_roots` on `self.chain`.
    pub fn accept_innocent(
        &self,
        payment: &[u8],
        accepted_roots: &[[u8; 32]],
        node_addr: SocketAddr,
    ) -> io::Result<Vec<Note>> {
        let payment = InnocentPayment::from_bytes(payment)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "malformed pool payment"))?;
        let roots = accepted_roots
            .iter()
            .map(|r| digest_from_bytes(r))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "malformed clean-deposit set root",
                )
            })?;
        accept_innocent_payment(
            &self.chain,
            &payment,
            &roots,
            &self.spending_key.incoming_viewing_key(),
            |tx| submit(node_addr, tx),
        )
    }

    /// Parallel batched `2 -> 1` consolidation across disjoint note pairs.
    pub fn consolidate_batched(
        &self,
        fee: Amount,
        target_max_notes: usize,
        batch_size: usize,
        node_addr: SocketAddr,
    ) -> io::Result<(PoolView, ConsolidationBatchReport)> {
        consolidate_notes_batched_for_key(
            &self.chain,
            &self.spending_key,
            self.cache_path.as_deref(),
            fee,
            target_max_notes,
            batch_size,
            node_addr,
        )
    }

    /// Executes retired-era / estate `LegacySweep` STARK proofs bound explicitly to `self.chain`.
    pub fn legacy_sweep(
        &self,
        legacy_key_uri: &str,
        deceased_account: Address,
        fee: Amount,
        node_addr: SocketAddr,
    ) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
        legacy_sweep_for_chain(
            &self.chain,
            legacy_key_uri,
            deceased_account,
            fee,
            node_addr,
        )
    }

    /// Builds and STARK-proves a retired-era unspent note revival (`SubmitEraMigrationRevival`).
    pub fn build_era_migration_revival(
        &self,
        req: &EraMigrationRevivalRequest,
    ) -> io::Result<(
        NodeRpcRequest,
        EraMigrationRevivalStatement,
        EraMigrationRevivalProof,
    )> {
        build_era_migration_revival_request(&self.chain, &self.spending_key, req)
    }

    /// Builds, proves, and submits a retired-era unspent note revival (`SubmitEraMigrationRevival`).
    pub fn revive_retired_era_note(
        &self,
        req: &EraMigrationRevivalRequest,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        let (rpc, _, _) = self.build_era_migration_revival(req)?;
        engine_rpc_call(node_addr, &rpc)
    }

    /// Transport-injected variant of [`Self::revive_retired_era_note`] (`DM-B1`).
    pub fn revive_retired_era_note_with_transport(
        &self,
        req: &EraMigrationRevivalRequest,
        transport: &mut RpcTransport,
    ) -> io::Result<NodeRpcResponse> {
        let (rpc, _, _) = self.build_era_migration_revival(req)?;
        transport_call_observed(transport, &rpc)
    }

    /// Builds and proves a Suite `0x03` emergency shielded-pool exit (`SubmitEmergencyPoolExit`).
    pub fn build_emergency_exit(
        &self,
        req: &EmergencyPoolExitRequest,
    ) -> io::Result<(NodeRpcRequest, EmergencyExitStatement, EmergencyExitProof)> {
        build_emergency_pool_exit_request(&self.chain, self.network_seed.as_bytes(), req)
    }

    /// Builds, proves, and submits a Suite `0x03` emergency shielded-pool exit.
    pub fn emergency_exit_note(
        &self,
        req: &EmergencyPoolExitRequest,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        let (rpc, _, _) = self.build_emergency_exit(req)?;
        engine_rpc_call(node_addr, &rpc)
    }

    /// Transport-injected variant of [`Self::emergency_exit_note`] (`DM-B1`).
    pub fn emergency_exit_note_with_transport(
        &self,
        req: &EmergencyPoolExitRequest,
        transport: &mut RpcTransport,
    ) -> io::Result<NodeRpcResponse> {
        let (rpc, _, _) = self.build_emergency_exit(req)?;
        transport_call_observed(transport, &rpc)
    }

    /// Builds and PQ-128 STARK-proves a constitutional holder-consent signal
    /// (`SubmitHolderSignal`, tag `219`) from this engine's unspent shielded notes.
    pub fn build_holder_signal(
        &self,
        version: u16,
        choice_str: &str,
        note_position: Option<u64>,
        spent_raw_pool_nullifiers: &[[u8; 32]],
        node_addr: SocketAddr,
    ) -> io::Result<BuiltHolderSignal> {
        cli_build_holder_signal_with_seed(
            self.network_seed.as_bytes(),
            version,
            choice_str,
            note_position,
            spent_raw_pool_nullifiers,
            node_addr,
        )
    }

    /// Submits a built constitutional holder-consent signal (`SubmitHolderSignal`, tag `219`).
    pub fn submit_holder_signal(
        &self,
        signal: &BuiltHolderSignal,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        cli_submit_holder_signal(signal.signal_bytes.clone(), node_addr)
    }

    /// Queries the live holder-consent tally for `proposal_id` (`GetHolderTally`, tag `220`).
    pub fn get_holder_tally(
        &self,
        proposal_id: Hash32,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        cli_get_holder_tally(proposal_id, node_addr)
    }

    /// Queries the live holder-consent tally for protocol release `version`.
    pub fn get_holder_tally_for_version(
        &self,
        version: u16,
        node_addr: SocketAddr,
    ) -> io::Result<NodeRpcResponse> {
        cli_get_holder_tally_for_version(version, node_addr)
    }

    /// Deterministically derives this session's PVW + RNS-BFV OMR key triple (`C-C10`).
    pub fn derive_omr_keys(
        &self,
        params: OmrParams,
    ) -> io::Result<(OmrSecretKey, PvwClueKey, DetectionKey)> {
        derive_omr_keys(self.network_seed.as_bytes(), params)
    }

    /// Registers a canonical `b"XOMR"` RNS-BFV [`DetectionKey`] with an OMR detector node (`C-C10`).
    pub fn submit_omr_detection_key(
        &self,
        node_addr: SocketAddr,
        dk: &DetectionKey,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    ) -> io::Result<OmrHintSubmission> {
        submit_omr_detection_key(node_addr, dk, from_epoch, max_matches, fee)
    }

    /// Registers a canonical `b"XOMR"` [`PvwClueKey`] with an OMR detector node (`C-C10`).
    pub fn submit_omr_clue_key(
        &self,
        node_addr: SocketAddr,
        ck: &PvwClueKey,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    ) -> io::Result<OmrHintSubmission> {
        submit_omr_clue_key(node_addr, ck, from_epoch, max_matches, fee)
    }

    /// Fetches and strictly validates a canonical RNS-BFV `b"XOMR"` [`xcr_crypto::omr::OmrDigest`]
    /// from `node_addr` (`C-C10`).
    pub fn fetch_omr_digest(
        &self,
        node_addr: SocketAddr,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> io::Result<OmrDigestFetch> {
        fetch_omr_digest(node_addr, hint_id, from_epoch, to_epoch)
    }

    /// Uploads a production `XOMRK2`-compressed [`DetectionKey`] in `<= 512 KiB` chunks via
    /// `NodeRpcRequest::SubmitOmrHintChunk` (tag `223`, `CR-12`).
    pub fn submit_omr_detection_key_chunked(
        &self,
        node_addr: SocketAddr,
        dk: &DetectionKey,
        k_max: u16,
        params_profile: u8,
    ) -> io::Result<OmrChunkedHintSubmission> {
        cli_submit_omr_hint_chunked(node_addr, dk, k_max, params_profile)
    }

    /// Transport-injected variant of [`Self::submit_omr_detection_key_chunked`].
    pub fn submit_omr_detection_key_chunked_with_transport(
        &self,
        transport: &mut RpcTransport,
        dk: &DetectionKey,
        k_max: u16,
        params_profile: u8,
    ) -> io::Result<OmrChunkedHintSubmission> {
        cli_submit_omr_hint_chunked_with_transport(transport, dk, k_max, params_profile)
    }

    /// Downloads and reassembles a production `b"XOMR"` OMR digest across `<= 512 KiB` chunks via
    /// `NodeRpcRequest::FetchOmrDigestChunk` (tag `224`, `CR-12`).
    pub fn fetch_omr_digest_chunked(
        &self,
        node_addr: SocketAddr,
        epoch: EpochId,
        hint_id: Hash32,
    ) -> io::Result<OmrChunkedDigestFetch> {
        cli_fetch_omr_digest_chunked(node_addr, epoch, hint_id)
    }

    /// Transport-injected variant of [`Self::fetch_omr_digest_chunked`].
    pub fn fetch_omr_digest_chunked_with_transport(
        &self,
        transport: &mut RpcTransport,
        epoch: EpochId,
        hint_id: Hash32,
    ) -> io::Result<OmrChunkedDigestFetch> {
        cli_fetch_omr_digest_chunked_with_transport(transport, epoch, hint_id)
    }

    /// Decrypts and authenticates a verified RNS-BFV `b"XOMR"` [`xcr_crypto::omr::OmrDigest`].
    pub fn recover_omr_digest(
        &self,
        sk: &OmrSecretKey,
        digest_bytes: &[u8],
    ) -> Result<Vec<RecoveredMessage>, OmrError> {
        recover_omr_digest(sk, digest_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;
    use xcr_stark_circuits::pool::NoteTree;

    #[test]
    fn shielded_pool_engine_uses_explicit_network_and_rotated_slh_dsa_256s_deposit() {
        let mut session = WalletSession::from_master_seed([0x44; 32], NetworkProfile::Mainnet);
        let genesis_addr = session.account_address();
        let rotated_binding = RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        };
        session.save_account_binding(&rotated_binding).unwrap();

        let engine = session.pool_engine();
        assert_eq!(engine.network(), NetworkProfile::Mainnet);
        assert_eq!(
            engine.chain_domain(),
            &NetworkProfile::Mainnet.chain_domain()
        );
        assert!(
            engine
                .shielded_address_uri()
                .starts_with("address/shielded:")
        );
        assert!(engine.ivk_uri().starts_with("xcrivk1_"));
        assert!(engine.fvk_uri().starts_with("xcrfvk1_"));
        let (legacy_acct, legacy_uri) = engine.legacy_sweep_key_uri();
        assert_eq!(legacy_acct, genesis_addr);
        assert!(legacy_uri.starts_with("xcrlegacy1_"));

        let root = NoteTree::new().root();
        let tx = engine
            .build_shield_tx(Amount::from_bits(50_000), Amount::from_bits(1_000), root)
            .expect("rotated SLH-DSA-256s shield tx must build");
        let dep = tx.deposit.as_ref().expect("deposit present");
        assert_eq!(dep.from, genesis_addr);
        assert_eq!(dep.public_key.scheme(), SignatureScheme::SlhDsa256s);
        assert!(
            dep.signature.len() > 20_000,
            "SLH-DSA-256s signature expected, got {} B",
            dep.signature.len()
        );
        assert!(
            xcr_crypto::verify_agile_signature_bytes(
                &dep.public_key,
                tx.tx_id(engine.chain_domain()).as_bytes(),
                &dep.signature,
                None,
                None,
            )
            .is_ok(),
            "rotated SLH-DSA-256s shield deposit signature must verify under explicit Mainnet chain"
        );
    }
}
