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

//! Epoch 0 unlock: the Bitcoin genesis proof, asking peers for it and the unlock RPCs.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

/// Set for this process by `--rehearse-genesis-standby`. Mainnet and Testnet ignore it.
static DEVNET_GENESIS_STANDBY_REHEARSAL: AtomicBool = AtomicBool::new(false);

/// Enables the LocalDevnet genesis-standby rehearsal for this process.
///
/// A rehearsal node stays at Epoch 0 with zero supply until a header chain verifies against the
/// compiled-in devnet rehearsal checkpoint. Mainnet still unlocks only through
/// [`VerifiableGenesisBeacon::from_mainnet_bitcoin_chain`].
pub fn set_devnet_genesis_standby_rehearsal(enabled: bool) {
    DEVNET_GENESIS_STANDBY_REHEARSAL.store(enabled, Ordering::Relaxed);
}

pub(super) fn devnet_genesis_standby_rehearsal(network: NetworkProfile) -> bool {
    DEVNET_GENESIS_STANDBY_REHEARSAL.load(Ordering::Relaxed)
        && network == NetworkProfile::LocalDevnet
}

/// A node in genesis standby asks one peer for the genesis proof this often.
pub(super) const GENESIS_PROOF_ASK_INTERVAL: Duration = Duration::from_secs(5);
/// An unlocked node sends the genesis proof to the same asking peer at most this often.
pub(super) const GENESIS_PROOF_SERVE_INTERVAL: Duration = Duration::from_secs(10);
/// Persisted Bitcoin 6th-confirmation unlock timestamp (`[LB-2]`).
pub(super) const GENESIS_UNLOCK_UNIX_FILE: &str = "genesis_unlock_unix.txt";

/// Extracts the verified 6th-confirmation header timestamp (falling back to the beacon launch
/// timestamp) used to enforce `NetworkProfile::min_genesis_open_secs()` (`[LB-2]`).
pub(super) fn extract_btc_unlock_unix(
    beacon: &VerifiableGenesisBeacon,
    proof: &BitcoinGenesisChainProof,
) -> u64 {
    proof
        .headers
        .last()
        .map(|h| u64::from(u32::from_le_bytes([h[68], h[69], h[70], h[71]])))
        .unwrap_or(beacon.launch_timestamp_unix)
        .max(beacon.launch_timestamp_unix)
}

/// Reads the durably persisted Bitcoin unlock timestamp, if present (`[LB-2]`).
pub(super) fn load_btc_unlock_unix(data_dir: &Path) -> Option<u64> {
    fs::read_to_string(data_dir.join(GENESIS_UNLOCK_UNIX_FILE))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

impl NodeState {
    /// Returns `true` iff this standby node is eligible to transitively unlock Epoch 0 from a
    /// peer's certified `epoch > 0` `SealChain` without downloading 2026 Bitcoin headers
    /// (`[CRIT-5]`: Year 1–1000 & firewalled/offline boot).
    ///
    /// Strictly refuses pre-launch unlock (`now_unix < MAINNET_GENESIS_UNIX`) unless either a
    /// post-launch `MAINNET_GENESIS_SEAL_ID` is compiled in or `LocalDevnet` rehearsal is active.
    pub(in crate::mesh_node) fn can_transitively_unlock_at(&self, now_unix: u64) -> bool {
        if !self.standby_locked || self.active_epoch != EpochId(0) {
            return false;
        }
        if devnet_genesis_standby_rehearsal(self.cfg.network) {
            return true;
        }
        self.cfg.network == NetworkProfile::Mainnet
            && (now_unix >= MAINNET_GENESIS_UNIX
                || xcr_epoch_kernel::seal_chain::MAINNET_GENESIS_SEAL_ID.is_some())
    }

    pub(in crate::mesh_node) fn can_transitively_unlock_now(&self) -> bool {
        self.can_transitively_unlock_at(current_unix_secs())
    }

    /// Starts `Epoch 0` from a verified genesis beacon and keeps the proof behind it.
    pub(super) fn unlock_epoch0(&mut self, b: &VerifiableGenesisBeacon, unlock: GenesisUnlock) {
        self.active_epoch = EpochId(0);
        self.active_epoch_seed = b.derive_epoch0_seed();
        self.epoch0_seed = self.active_epoch_seed;
        self.share_dag = new_share_dag(&self.rules, self.active_epoch, self.active_epoch_seed);
        self.share_meta.clear();
        self.has_mined_current_epoch = false;
        self.epoch_started_at = Instant::now();
        self.standby_locked = false;
        self.btc_poll_stop.store(true, Ordering::Relaxed);
        let unlock_unix = extract_btc_unlock_unix(b, &unlock.proof);
        self.btc_genesis_unlock_unix = Some(unlock_unix);
        // [CRIT-5] / [LB-2]: Persist genesis files atomically via `replace_file_durably` so power
        // loss mid-write can never leave a truncated `genesis_headers.bin`.
        let beacon_note = format!("{}\n{}\n", b.external_randomness_hex, b.public_headline);
        let _ = xcr_durable_fs::replace_file_durably(&self.beacon_file, beacon_note.as_bytes());
        let _ = xcr_durable_fs::replace_file_durably(
            &self.genesis_headers_file,
            &unlock.proof.to_bytes(),
        );
        let _ = xcr_durable_fs::replace_file_durably(
            &self.cfg.data_dir.join(GENESIS_UNLOCK_UNIX_FILE),
            format!("{unlock_unix}\n").as_bytes(),
        );
        println!(
            "[GENESIS] Mainnet Epoch 0 unlocked: {} (seed {})",
            b.public_headline, self.active_epoch_seed
        );
        self.genesis_proof = Some(unlock);
    }

    /// Hands this node a genesis proof, from a peer (`heard_from`), the operator or the node's
    /// own Bitcoin fetcher. The proof is verified against the checkpoint compiled into this
    /// release and nothing else. A node in standby then starts `Epoch 0` and passes the proof
    /// on; a node that has already started keeps its seed whatever the proof says.
    pub(super) fn apply_genesis_proof(
        &mut self,
        proof: &BitcoinGenesisChainProof,
        heard_from: Option<SocketAddr>,
    ) -> Result<GenesisProofVerdict, &'static str> {
        let rehearse = devnet_genesis_standby_rehearsal(self.cfg.network);
        let verdict = judge_genesis_proof(
            self.standby_locked,
            self.genesis_proof.as_ref(),
            proof,
            |p| {
                if rehearse {
                    VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(
                        current_unix_secs(),
                        p,
                    )
                } else {
                    VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(current_unix_secs(), p)
                }
            },
        )?;
        if let GenesisProofVerdict::Unlock { beacon, unlock, .. } = &verdict {
            self.unlock_epoch0(beacon, unlock.clone());
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                heard_from,
                &P2pMessage::AnnounceGenesisProof {
                    headers: unlock.proof.headers.clone(),
                },
            );
        }
        Ok(verdict)
    }

    pub(super) fn on_announce_genesis_proof(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::AnnounceGenesisProof { headers } = msg else {
            unreachable!("dispatched by message type")
        };
        // Once out of standby there is nothing a proof could change, so it is not even checked.
        if self.standby_locked {
            let _ = self.apply_genesis_proof(&BitcoinGenesisChainProof { headers }, Some(src));
        }
        Ok(Flow::Continue)
    }

    /// A peer in standby asks for the genesis proof: send it, at most once per
    /// [`GENESIS_PROOF_SERVE_INTERVAL`] to the same peer.
    pub(super) fn on_request_genesis_proof(&mut self, src: SocketAddr) {
        let Some(unlock) = &self.genesis_proof else {
            return;
        };
        let now = Instant::now();
        if !self.p2p_request_budget.allow_request(src, now) {
            return;
        }
        self.genesis_proof_served
            .retain(|_, at| now.saturating_duration_since(*at) < GENESIS_PROOF_SERVE_INTERVAL);
        if self.genesis_proof_served.contains_key(&src) {
            return;
        }
        let reply = P2pMessage::AnnounceGenesisProof {
            headers: unlock.proof.headers.clone(),
        };
        if !self
            .p2p_request_budget
            .allow_response_bytes(src, reply.encoded_size_hint(), false, now)
        {
            return;
        }
        if self.genesis_proof_served.len() >= MAX_ESTABLISHED_SESSIONS
            && let Some(oldest) = self
                .genesis_proof_served
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(&k, _)| k)
        {
            self.genesis_proof_served.remove(&oldest);
        }
        self.genesis_proof_served.insert(src, now);
        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
    }

    /// While in standby after the genesis time, asks one peer at a time, in turn, for the
    /// genesis proof. The proof is some tens of kilobytes, so unlocked nodes send it when asked
    /// and once when they unlock, not on a timer.
    pub(super) fn ask_for_genesis_proof(&mut self) {
        if !self.standby_locked
            || current_unix_secs() < MAINNET_GENESIS_UNIX
            || self.genesis_proof_asked.0.elapsed() < GENESIS_PROOF_ASK_INTERVAL
        {
            return;
        }
        let peers: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, peer)| peer.hello.is_some())
            .map(|(&addr, _)| addr)
            .collect();
        if peers.is_empty() {
            return;
        }
        let turn = self.genesis_proof_asked.1;
        self.genesis_proof_asked = (Instant::now(), turn.wrapping_add(1));
        let _ = send_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            peers[turn % peers.len()],
            &P2pMessage::RequestGenesisProof,
        );
    }

    pub(super) fn rpc_unlock_genesis_with_headers(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::UnlockGenesisWithHeaders { headers } = req else {
            unreachable!("dispatched by message type")
        };
        if !self.endpoint.admin_received_on_loopback(src) || !admin_verified {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error(
                    "UnlockGenesisWithHeaders requires loopback and valid admin.cookie".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        let (unlocked, message) =
            match self.apply_genesis_proof(&BitcoinGenesisChainProof { headers }, None) {
                Ok(GenesisProofVerdict::Unlock { crossing, .. }) => (
                    true,
                    format!(
                        "Epoch 0 unlocked from Bitcoin block {} (height {}), verified from the pinned checkpoint with {GENESIS_CROSSING_CONFIRMATIONS} confirmations",
                        crossing.block_hash.to_hex(),
                        crossing.height
                    ),
                ),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true }) => (
                    true,
                    "Epoch 0 was already unlocked; the proof is valid and nothing changed"
                        .to_owned(),
                ),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: false }) => (
                    false,
                    "this node already unlocked Epoch 0 from a different Bitcoin block; the proof was ignored and nothing changed"
                        .to_owned(),
                ),
                Err(why) => (false, why.to_owned()),
            };
        let resp = NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch: self.active_epoch,
            epoch0_seed: self.active_epoch_seed,
            message,
        };
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }
}
