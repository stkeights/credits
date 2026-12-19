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

//! Pure `#![no_std]` Sans-I/O validator write-before-send anti-equivocation guards for epoch-seal
//! BFT votes ([`SealVoteSafetyGuard`]) and 3-round BFT DAG order votes / authored vertices
//! ([`DagVoteSafetyGuard`]).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Monotonic epoch/round progression, Tendermint lock/unlock safety, and
//!   single-vote-per-slot anti-equivocation rules protect validator liveness and finality safety.
//! - `[CUSTODY-STORAGE-FROZEN]`: Persisted safety state bytes use the frozen
//!   [`SealSafetyState::encode`] / [`DagSafetyState::encode`] wire formats so restarted validators
//!   remain backwards-readable across node upgrades.
//!
//! Every signed validator vote is wrapped in a sealed, non-`Copy`, non-`Clone` capability token
//! ([`PersistedSealVote`], [`PersistedDagVote`], [`PersistedDagVertex`]) that can ONLY be minted
//! after [`DurableVoteJournal::persist_and_fsync`] has succeeded on the updated safety state bytes.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use xcr_consensus::{
    DagOrderVote, DagSafetyState, SealSafetyState, SealVote, SealVoteKind, dag_order_vote_message,
    seal_vote_signing_bytes,
};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32, StateCommitment};

// ============================================================================================== //
// Pure Sans-I/O durability journal trait & error taxonomy
// ============================================================================================== //

/// Pure `#![no_std]` write-before-send durability journal for validator anti-equivocation state.
pub trait DurableVoteJournal {
    type Error;

    /// Atomically persists and `fsync`s the updated safety state bytes BEFORE any validator
    /// vote leaves the process.
    fn persist_and_fsync(&mut self, encoded_state: &[u8]) -> Result<(), Self::Error>;
}

/// Deterministic refusal reason returned by [`SealVoteSafetyGuard`] or [`DagVoteSafetyGuard`].
/// On any error, the guard's in-memory safety state is unchanged and no vote is ever signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteSafetyError<E> {
    /// Vote or advance request named an epoch inconsistent with the guard's monotonic epoch.
    EpochMismatch { expected: EpochId, got: EpochId },
    /// Attempted to sign in a round strictly behind the highest already-signed round.
    RoundRegression { highest_signed: u32, got: u32 },
    /// Attempted to sign a conflicting vote or vertex in an already-committed slot.
    Equivocation { reason: &'static str },
    /// Attempted to vote for a seal that conflicts with the validator's active lock.
    LockViolation {
        locked_round: u32,
        locked_seal_id: Hash32,
    },
    /// Vote carried malformed V3 extension metadata (e.g. `Some(StateCommitment::V1_256(_))`).
    InvalidVoteMetadata(&'static str),
    /// The [`DurableVoteJournal`] failed to persist and `fsync` before signing.
    PersistFailed(E),
}

impl<E> VoteSafetyError<E> {
    /// Maps the journal error variant while preserving all pure safety error variants.
    pub fn map_persist<F>(self, f: impl FnOnce(E) -> F) -> VoteSafetyError<F> {
        match self {
            Self::EpochMismatch { expected, got } => {
                VoteSafetyError::EpochMismatch { expected, got }
            }
            Self::RoundRegression {
                highest_signed,
                got,
            } => VoteSafetyError::RoundRegression {
                highest_signed,
                got,
            },
            Self::Equivocation { reason } => VoteSafetyError::Equivocation { reason },
            Self::LockViolation {
                locked_round,
                locked_seal_id,
            } => VoteSafetyError::LockViolation {
                locked_round,
                locked_seal_id,
            },
            Self::InvalidVoteMetadata(msg) => VoteSafetyError::InvalidVoteMetadata(msg),
            Self::PersistFailed(e) => VoteSafetyError::PersistFailed(f(e)),
        }
    }
}

impl VoteSafetyError<Infallible> {
    /// Widens a pure check error into `VoteSafetyError<E>` for any journal error type `E`.
    pub fn widen<E>(self) -> VoteSafetyError<E> {
        self.map_persist(|never| match never {})
    }
}

impl<E: fmt::Display> fmt::Display for VoteSafetyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EpochMismatch { expected, got } => write!(
                f,
                "vote safety epoch mismatch: expected epoch {}, got {}",
                expected.0, got.0
            ),
            Self::RoundRegression {
                highest_signed,
                got,
            } => write!(
                f,
                "vote safety round regression: highest signed round is {highest_signed}, got {got}"
            ),
            Self::Equivocation { reason } => {
                write!(f, "vote safety blocked equivocation: {reason}")
            }
            Self::LockViolation {
                locked_round,
                locked_seal_id,
            } => write!(
                f,
                "vote safety lock violation: locked in round {locked_round} on seal {:02x?}",
                &locked_seal_id.as_bytes()[..4]
            ),
            Self::InvalidVoteMetadata(msg) => write!(f, "invalid vote metadata: {msg}"),
            Self::PersistFailed(e) => {
                write!(f, "durable vote journal persist_and_fsync failed: {e}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for VoteSafetyError<E> {}

// ============================================================================================== //
// Epoch-seal BFT vote write-before-sign guard & sealed capability token
// ============================================================================================== //

/// Parameters for one validator epoch-seal vote guarded by [`SealVoteSafetyGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealVoteRequest {
    pub epoch: EpochId,
    pub round: u32,
    pub kind: SealVoteKind,
    /// Target seal ID (`None` for a nil vote).
    pub seal_id: Option<Hash32>,
    /// For a non-nil `Prevote`, the earlier round in which `seal_id` gathered a prevote quorum
    /// (allowing unlock if `locked_round <= valid_round < round`).
    pub valid_round: Option<u32>,
    /// Ledger state root attested by this vote.
    pub state_root: Hash32,
    /// Signing validator address.
    pub validator: Address,
    /// Optional validator wall-clock sample committed under V3 vote signing.
    pub reported_unix: Option<u64>,
    /// Optional wide state commitment (`V2_384` or `V3_512`; `V1_256` must be `None`).
    pub wide_state_commitment: Option<StateCommitment>,
}

/// Sealed, non-`Copy`, non-`Clone` capability token proving that the updated [`SealSafetyState`]
/// was durably persisted and `fsync`ed through [`DurableVoteJournal`] BEFORE the vote was signed.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedSealVote {
    vote: SealVote,
    persisted_bytes_len: usize,
}

impl PersistedSealVote {
    /// Read-only view of the signed [`SealVote`] ready for P2P gossip.
    #[must_use]
    #[inline]
    pub const fn vote(&self) -> &SealVote {
        &self.vote
    }

    /// Consumes the token and returns the signed [`SealVote`].
    #[must_use]
    #[inline]
    pub fn into_vote(self) -> SealVote {
        self.vote
    }

    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.vote.epoch
    }

    #[must_use]
    #[inline]
    pub const fn round(&self) -> u32 {
        self.vote.round
    }

    #[must_use]
    #[inline]
    pub const fn kind(&self) -> SealVoteKind {
        self.vote.kind
    }

    #[must_use]
    #[inline]
    pub const fn seal_id(&self) -> Option<Hash32> {
        self.vote.seal_id
    }

    /// Byte length of the [`SealSafetyState`] image durably persisted before signing.
    #[must_use]
    #[inline]
    pub const fn persisted_bytes_len(&self) -> usize {
        self.persisted_bytes_len
    }
}

/// Pure `#![no_std]` anti-equivocation state machine enforcing Tendermint monotonic epoch/round,
/// lock/unlock, and write-before-sign durability over [`SealSafetyState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealVoteSafetyGuard {
    state: SealSafetyState,
}

impl SealVoteSafetyGuard {
    /// Creates a fresh guard initialized for `epoch` with no prior votes or locks.
    #[must_use]
    pub fn new(epoch: EpochId) -> Self {
        Self {
            state: SealSafetyState {
                epoch,
                ..SealSafetyState::default()
            },
        }
    }

    /// Restores a guard directly from an existing [`SealSafetyState`].
    #[must_use]
    pub const fn from_safety_state(state: SealSafetyState) -> Self {
        Self { state }
    }

    /// Restores a guard from persisted `seal_votes.bin` bytes via [`SealSafetyState::decode`].
    #[must_use]
    pub fn from_persisted_bytes(bytes: &[u8]) -> Option<Self> {
        SealSafetyState::decode(bytes).map(Self::from_safety_state)
    }

    /// Read-only view of the durable [`SealSafetyState`].
    #[must_use]
    #[inline]
    pub const fn safety_state(&self) -> &SealSafetyState {
        &self.state
    }

    /// Active epoch protected by this guard.
    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.state.epoch
    }

    /// Highest round in which this guard has already persisted a vote, if any.
    #[must_use]
    pub fn highest_signed_round(&self) -> Option<u32> {
        self.state.signed.keys().map(|&(r, _)| r).max()
    }

    /// Advances the guard strictly forward to `next_epoch` (`next_epoch > self.epoch()`),
    /// durably persisting the reset [`SealSafetyState`] before mutating in-memory state.
    pub fn advance_epoch<J: DurableVoteJournal>(
        &mut self,
        next_epoch: EpochId,
        journal: &mut J,
    ) -> Result<(), VoteSafetyError<J::Error>> {
        if next_epoch <= self.state.epoch {
            return Err(VoteSafetyError::EpochMismatch {
                expected: EpochId(self.state.epoch.0.saturating_add(1)),
                got: next_epoch,
            });
        }
        let candidate = SealSafetyState {
            epoch: next_epoch,
            ..SealSafetyState::default()
        };
        let encoded = candidate.encode();
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;
        self.state = candidate;
        Ok(())
    }

    /// Records a polka-certified valid `(round, seal_id)` into [`SealSafetyState::valid`],
    /// durably persisting before updating in-memory state.
    pub fn record_valid_polka<J: DurableVoteJournal>(
        &mut self,
        round: u32,
        seal_id: Hash32,
        journal: &mut J,
    ) -> Result<(), VoteSafetyError<J::Error>> {
        if let Some((prev_round, prev_id)) = self.state.valid {
            if round < prev_round {
                return Err(VoteSafetyError::RoundRegression {
                    highest_signed: prev_round,
                    got: round,
                });
            }
            if round == prev_round && prev_id != seal_id {
                return Err(VoteSafetyError::Equivocation {
                    reason: "conflicting valid polka recorded for the same round",
                });
            }
        }
        let mut candidate = self.state.clone();
        candidate.valid = Some((round, seal_id));
        let encoded = candidate.encode();
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;
        self.state = candidate;
        Ok(())
    }

    /// Pure pre-check validating whether `request` satisfies all monotonic epoch/round,
    /// anti-equivocation, V3 metadata, and Tendermint lock rules without mutating state.
    pub fn can_vote(&self, request: &SealVoteRequest) -> Result<(), VoteSafetyError<Infallible>> {
        self.prepare_candidate(request).map(|_| ())
    }

    /// Validates `request` against a cloned candidate [`SealSafetyState`], durably persists and
    /// `fsync`s the encoded candidate state via `journal` **BEFORE** committing in-memory state
    /// and invoking `signer`, and mints a sealed [`PersistedSealVote`].
    ///
    /// If validation or `journal.persist_and_fsync` fails, `self` is left completely unchanged
    /// and `signer` is NEVER invoked.
    pub fn sign_and_persist_seal_vote<J: DurableVoteJournal>(
        &mut self,
        chain: &ChainDomain,
        request: &SealVoteRequest,
        journal: &mut J,
        signer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<PersistedSealVote, VoteSafetyError<J::Error>> {
        // 1. Validate every safety invariant on a cloned candidate state FIRST.
        let candidate = self
            .prepare_candidate(request)
            .map_err(VoteSafetyError::widen)?;

        // 2. Encode the updated SealSafetyState deterministically.
        let encoded = candidate.encode();

        // 3. Persist & fsync BEFORE mutating memory or invoking the signer closure.
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;

        // 4. Commit updated safety state in memory only after durable persistence succeeded.
        self.state = candidate;

        // 5. Compute canonical V2/V3 signing bytes and invoke the caller's signer closure.
        let signing_bytes = seal_vote_signing_bytes(
            chain,
            request.epoch,
            request.round,
            request.kind,
            request.seal_id,
            request.state_root,
            request.reported_unix,
            request.wide_state_commitment,
        );
        let signature = signer(&signing_bytes);

        let vote = SealVote {
            epoch: request.epoch,
            round: request.round,
            kind: request.kind,
            seal_id: request.seal_id,
            state_root: request.state_root,
            validator: request.validator,
            signature,
            reported_unix: request.reported_unix,
            wide_state_commitment: request.wide_state_commitment,
        };
        Ok(PersistedSealVote {
            vote,
            persisted_bytes_len: encoded.len(),
        })
    }

    fn prepare_candidate(
        &self,
        request: &SealVoteRequest,
    ) -> Result<SealSafetyState, VoteSafetyError<Infallible>> {
        if request.epoch != self.state.epoch {
            return Err(VoteSafetyError::EpochMismatch {
                expected: self.state.epoch,
                got: request.epoch,
            });
        }
        if matches!(
            request.wide_state_commitment,
            Some(StateCommitment::V1_256(_))
        ) {
            return Err(VoteSafetyError::InvalidVoteMetadata(
                "V1_256 must be encoded as None in wide_state_commitment",
            ));
        }

        let key = (request.round, request.kind);
        let already_signed_slot = self.state.signed.get(&key).copied();

        // Enforce monotonic round progression (never sign in a round strictly behind the highest
        // already-signed round).
        if let Some(highest) = self.highest_signed_round()
            && request.round < highest
        {
            return Err(VoteSafetyError::RoundRegression {
                highest_signed: highest,
                got: request.round,
            });
        }

        // Anti-equivocation check on `(round, kind)` including V3 vote metadata.
        if let Some(existing_seal_id) = already_signed_slot {
            if existing_seal_id != request.seal_id {
                return Err(VoteSafetyError::Equivocation {
                    reason: "conflicting seal_id already signed for (round, kind)",
                });
            }
            if let Some((existing_unix, existing_wide)) =
                self.state.signed_vote_metadata(request.round, request.kind)
                && (existing_unix != request.reported_unix
                    || existing_wide != request.wide_state_commitment)
            {
                return Err(VoteSafetyError::Equivocation {
                    reason: "conflicting V3 vote metadata already signed for (round, kind)",
                });
            }
        } else if request.kind == SealVoteKind::Prevote
            && self
                .state
                .signed
                .contains_key(&(request.round, SealVoteKind::Precommit))
        {
            return Err(VoteSafetyError::Equivocation {
                reason: "cannot cast a fresh prevote after precommitting in the same round",
            });
        }

        // Tendermint lock/unlock safety rules.
        match (request.kind, request.seal_id) {
            (SealVoteKind::Prevote, Some(target_id)) => {
                if let Some(vr) = request.valid_round
                    && vr >= request.round
                {
                    return Err(VoteSafetyError::InvalidVoteMetadata(
                        "valid_round must be strictly less than vote round",
                    ));
                }
                if let Some((locked_round, locked_id)) = self.state.locked {
                    let unlocked_by_polka = request
                        .valid_round
                        .is_some_and(|vr| vr < request.round && locked_round <= vr);
                    if locked_id != target_id && !unlocked_by_polka {
                        return Err(VoteSafetyError::LockViolation {
                            locked_round,
                            locked_seal_id: locked_id,
                        });
                    }
                }
            }
            (SealVoteKind::Precommit, Some(target_id)) => {
                if let Some((locked_round, locked_id)) = self.state.locked
                    && (locked_round > request.round
                        || (locked_round == request.round && locked_id != target_id))
                {
                    return Err(VoteSafetyError::LockViolation {
                        locked_round,
                        locked_seal_id: locked_id,
                    });
                }
            }
            (_, None) => {
                // Nil votes are always lock-compatible and never release an existing lock.
            }
        }

        let mut candidate = self.state.clone();
        if !candidate.record_own_vote(
            request.round,
            request.kind,
            request.seal_id,
            request.reported_unix,
            request.wide_state_commitment,
        ) {
            return Err(VoteSafetyError::Equivocation {
                reason: "SealSafetyState::record_own_vote rejected conflicting vote",
            });
        }

        // Locking rule: a non-nil precommit locks on `(round, seal_id)` and records it as valid.
        if request.kind == SealVoteKind::Precommit
            && let Some(target_id) = request.seal_id
        {
            candidate.locked = Some((request.round, target_id));
            candidate.valid = Some((request.round, target_id));
        }

        Ok(candidate)
    }
}

// ============================================================================================== //
// BFT DAG vote & authored-round write-before-sign guard & sealed capability tokens
// ============================================================================================== //

/// Parameters for one validator BFT DAG wave-order vote guarded by [`DagVoteSafetyGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DagVoteRequest {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub batch_digest: Hash32,
    pub validator: Address,
}

/// Sealed, non-`Copy`, non-`Clone` capability token proving that the updated [`DagSafetyState`]
/// was durably persisted and `fsync`ed through [`DurableVoteJournal`] BEFORE the DAG order vote
/// was signed.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedDagVote {
    vote: DagOrderVote,
    persisted_bytes_len: usize,
}

impl PersistedDagVote {
    /// Read-only view of the signed [`DagOrderVote`] ready for P2P gossip.
    #[must_use]
    #[inline]
    pub const fn vote(&self) -> &DagOrderVote {
        &self.vote
    }

    /// Consumes the token and returns the signed [`DagOrderVote`].
    #[must_use]
    #[inline]
    pub fn into_vote(self) -> DagOrderVote {
        self.vote
    }

    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.vote.epoch
    }

    #[must_use]
    #[inline]
    pub const fn wave(&self) -> u64 {
        self.vote.wave
    }

    #[must_use]
    #[inline]
    pub const fn anchor_id(&self) -> Hash32 {
        self.vote.anchor_id
    }

    #[must_use]
    #[inline]
    pub const fn batch_digest(&self) -> Hash32 {
        self.vote.batch_digest
    }

    /// Byte length of the [`DagSafetyState`] image durably persisted before signing.
    #[must_use]
    #[inline]
    pub const fn persisted_bytes_len(&self) -> usize {
        self.persisted_bytes_len
    }
}

/// Sealed, non-`Copy`, non-`Clone` capability token proving that `(epoch, round, vertex_id)` was
/// durably persisted and `fsync`ed into [`DagSafetyState::authored_rounds`] BEFORE signing the
/// DAG vertex.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistedDagVertex {
    epoch: EpochId,
    round: u64,
    vertex_id: Hash32,
    signature: Vec<u8>,
    persisted_bytes_len: usize,
}

impl PersistedDagVertex {
    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.epoch
    }

    #[must_use]
    #[inline]
    pub const fn round(&self) -> u64 {
        self.round
    }

    #[must_use]
    #[inline]
    pub const fn vertex_id(&self) -> Hash32 {
        self.vertex_id
    }

    #[must_use]
    #[inline]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    #[must_use]
    #[inline]
    pub fn into_signature(self) -> Vec<u8> {
        self.signature
    }

    /// Byte length of the [`DagSafetyState`] image durably persisted before signing.
    #[must_use]
    #[inline]
    pub const fn persisted_bytes_len(&self) -> usize {
        self.persisted_bytes_len
    }
}

/// Pure `#![no_std]` anti-equivocation state machine enforcing single vertex per `(epoch, round)`
/// and single order vote per `(epoch, wave)` with write-before-sign durability over
/// [`DagSafetyState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagVoteSafetyGuard {
    state: DagSafetyState,
}

impl DagVoteSafetyGuard {
    /// Creates a fresh guard initialized for `epoch`.
    #[must_use]
    pub const fn new(epoch: EpochId) -> Self {
        Self {
            state: DagSafetyState::new(epoch),
        }
    }

    /// Restores a guard directly from an existing [`DagSafetyState`].
    #[must_use]
    pub const fn from_safety_state(state: DagSafetyState) -> Self {
        Self { state }
    }

    /// Restores a guard from persisted `dag_votes.bin` bytes via [`DagSafetyState::decode`].
    #[must_use]
    pub fn from_persisted_bytes(bytes: &[u8]) -> Option<Self> {
        DagSafetyState::decode(bytes).map(Self::from_safety_state)
    }

    /// Read-only view of the durable [`DagSafetyState`].
    #[must_use]
    #[inline]
    pub const fn safety_state(&self) -> &DagSafetyState {
        &self.state
    }

    /// Active epoch protected by this guard.
    #[must_use]
    #[inline]
    pub const fn epoch(&self) -> EpochId {
        self.state.epoch
    }

    /// Advances the guard strictly forward to `next_epoch` (`next_epoch > self.epoch()`),
    /// durably persisting the reset [`DagSafetyState`] before mutating in-memory state.
    pub fn advance_epoch<J: DurableVoteJournal>(
        &mut self,
        next_epoch: EpochId,
        journal: &mut J,
    ) -> Result<(), VoteSafetyError<J::Error>> {
        if next_epoch <= self.state.epoch {
            return Err(VoteSafetyError::EpochMismatch {
                expected: EpochId(self.state.epoch.0.saturating_add(1)),
                got: next_epoch,
            });
        }
        let candidate = DagSafetyState::new(next_epoch);
        let encoded = candidate.encode();
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;
        self.state = candidate;
        Ok(())
    }

    /// Pure pre-check validating whether `request` may be signed without equivocating on
    /// `(epoch, wave)`.
    pub fn can_vote(&self, request: &DagVoteRequest) -> Result<(), VoteSafetyError<Infallible>> {
        self.prepare_order_vote_candidate(request).map(|_| ())
    }

    /// Pure pre-check validating whether `vertex_id` may be authored in `(epoch, round)` without
    /// equivocating.
    pub fn can_author_round(
        &self,
        epoch: EpochId,
        round: u64,
        vertex_id: Hash32,
    ) -> Result<(), VoteSafetyError<Infallible>> {
        self.prepare_authored_round_candidate(epoch, round, vertex_id)
            .map(|_| ())
    }

    /// Validates `request` against a cloned candidate [`DagSafetyState`] (enforcing at most one
    /// `(anchor_id, batch_digest)` per `(epoch, wave)`), durably persists and `fsync`s the encoded
    /// state via `journal` **BEFORE** committing in-memory state and invoking `signer`, and mints
    /// a sealed [`PersistedDagVote`].
    ///
    /// If validation or `journal.persist_and_fsync` fails, `self` is left completely unchanged
    /// and `signer` is NEVER invoked.
    pub fn sign_and_persist_dag_vote<J: DurableVoteJournal>(
        &mut self,
        chain: &ChainDomain,
        request: &DagVoteRequest,
        journal: &mut J,
        signer: impl FnOnce(&Hash32) -> Vec<u8>,
    ) -> Result<PersistedDagVote, VoteSafetyError<J::Error>> {
        let candidate = self
            .prepare_order_vote_candidate(request)
            .map_err(VoteSafetyError::widen)?;

        let encoded = candidate.encode();
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;

        self.state = candidate;

        let msg = dag_order_vote_message(
            chain,
            request.epoch,
            request.wave,
            request.anchor_id,
            request.batch_digest,
        );
        let signature = signer(&msg);

        let vote = DagOrderVote {
            epoch: request.epoch,
            wave: request.wave,
            anchor_id: request.anchor_id,
            batch_digest: request.batch_digest,
            validator: request.validator,
            signature,
        };
        Ok(PersistedDagVote {
            vote,
            persisted_bytes_len: encoded.len(),
        })
    }

    /// Validates `(epoch, round, vertex_id)` against a cloned candidate [`DagSafetyState`]
    /// (enforcing at most one vertex per `(epoch, round)`), durably persists and `fsync`s the
    /// encoded state via `journal` **BEFORE** committing in-memory state and invoking `signer`,
    /// and mints a sealed [`PersistedDagVertex`].
    pub fn sign_and_persist_dag_vertex<J: DurableVoteJournal>(
        &mut self,
        epoch: EpochId,
        round: u64,
        vertex_id: Hash32,
        journal: &mut J,
        signer: impl FnOnce(&Hash32) -> Vec<u8>,
    ) -> Result<PersistedDagVertex, VoteSafetyError<J::Error>> {
        let candidate = self
            .prepare_authored_round_candidate(epoch, round, vertex_id)
            .map_err(VoteSafetyError::widen)?;

        let encoded = candidate.encode();
        journal
            .persist_and_fsync(&encoded)
            .map_err(VoteSafetyError::PersistFailed)?;

        self.state = candidate;
        let signature = signer(&vertex_id);

        Ok(PersistedDagVertex {
            epoch,
            round,
            vertex_id,
            signature,
            persisted_bytes_len: encoded.len(),
        })
    }

    fn prepare_order_vote_candidate(
        &self,
        request: &DagVoteRequest,
    ) -> Result<DagSafetyState, VoteSafetyError<Infallible>> {
        if request.epoch != self.state.epoch {
            return Err(VoteSafetyError::EpochMismatch {
                expected: self.state.epoch,
                got: request.epoch,
            });
        }
        let mut candidate = self.state.clone();
        if !candidate.record_order_vote(request.wave, request.anchor_id, request.batch_digest) {
            return Err(VoteSafetyError::Equivocation {
                reason: "conflicting DAG order vote already signed for (epoch, wave)",
            });
        }
        Ok(candidate)
    }

    fn prepare_authored_round_candidate(
        &self,
        epoch: EpochId,
        round: u64,
        vertex_id: Hash32,
    ) -> Result<DagSafetyState, VoteSafetyError<Infallible>> {
        if epoch != self.state.epoch {
            return Err(VoteSafetyError::EpochMismatch {
                expected: self.state.epoch,
                got: epoch,
            });
        }
        let mut candidate = self.state.clone();
        if !candidate.record_authored_round(round, vertex_id) {
            return Err(VoteSafetyError::Equivocation {
                reason: "conflicting DAG vertex already authored for (epoch, round)",
            });
        }
        Ok(candidate)
    }
}

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::{Keypair, SignatureScheme};

    struct RecordingJournal {
        events: Vec<&'static str>,
        last_bytes: Vec<u8>,
        fail_next: bool,
    }

    impl RecordingJournal {
        fn new() -> Self {
            Self {
                events: Vec::new(),
                last_bytes: Vec::new(),
                fail_next: false,
            }
        }
    }

    impl DurableVoteJournal for RecordingJournal {
        type Error = &'static str;

        fn persist_and_fsync(&mut self, encoded_state: &[u8]) -> Result<(), Self::Error> {
            self.events.push("fsync");
            if self.fail_next {
                self.fail_next = false;
                return Err("injected fsync failure");
            }
            self.last_bytes = encoded_state.to_vec();
            Ok(())
        }
    }

    #[test]
    fn seal_vote_guard_enforces_strict_fsync_before_sign_and_rolls_back_on_failure() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x11; 32]);
        let validator = kp.address();
        let seal_a = Hash32([0xaa; 32]);
        let seal_b = Hash32([0xbb; 32]);
        let state_root = Hash32([0x22; 32]);

        let mut guard = SealVoteSafetyGuard::new(EpochId(5));
        let mut journal = RecordingJournal::new();

        let req_prevote = SealVoteRequest {
            epoch: EpochId(5),
            round: 0,
            kind: SealVoteKind::Prevote,
            seal_id: Some(seal_a),
            valid_round: None,
            state_root,
            validator,
            reported_unix: Some(1_800_000_000),
            wide_state_commitment: None,
        };

        // 1. Strict ["fsync", "sign"] call order!
        let mut sign_log = Vec::new();
        let persisted = guard
            .sign_and_persist_seal_vote(&chain, &req_prevote, &mut journal, |msg| {
                sign_log.push("sign");
                kp.sign(msg).to_bytes()
            })
            .expect("prevote persists and signs");
        let mut combined_order = journal.events.clone();
        combined_order.extend_from_slice(&sign_log);
        assert_eq!(combined_order, vec!["fsync", "sign"]);
        assert_eq!(persisted.epoch(), EpochId(5));
        assert_eq!(persisted.round(), 0);
        assert_eq!(persisted.kind(), SealVoteKind::Prevote);
        assert_eq!(persisted.seal_id(), Some(seal_a));
        assert_eq!(persisted.persisted_bytes_len(), journal.last_bytes.len());

        // Reloading from persisted bytes reproduces the exact guard state.
        let reloaded = SealVoteSafetyGuard::from_persisted_bytes(&journal.last_bytes)
            .expect("decodable persisted seal safety state");
        assert_eq!(reloaded, guard);

        // 2. Conflicting prevote for same (round=0, Prevote) is rejected BEFORE fsync or sign.
        journal.events.clear();
        let mut signer_called = false;
        let conflicting_req = SealVoteRequest {
            seal_id: Some(seal_b),
            ..req_prevote
        };
        let err = guard
            .sign_and_persist_seal_vote(&chain, &conflicting_req, &mut journal, |msg| {
                signer_called = true;
                kp.sign(msg).to_bytes()
            })
            .unwrap_err();
        assert!(matches!(err, VoteSafetyError::Equivocation { .. }));
        assert!(!signer_called, "signer must never run on equivocation");
        assert!(
            journal.events.is_empty(),
            "journal must not be written on equivocation"
        );

        // 3. Conflicting V3 metadata (reported_unix) for the same slot is also rejected!
        let conflicting_meta_req = SealVoteRequest {
            reported_unix: Some(1_800_000_001),
            ..req_prevote
        };
        let err_meta = guard
            .sign_and_persist_seal_vote(&chain, &conflicting_meta_req, &mut journal, |_| {
                signer_called = true;
                Vec::new()
            })
            .unwrap_err();
        assert!(matches!(err_meta, VoteSafetyError::Equivocation { .. }));
        assert!(!signer_called);

        // 4. Sink failure leaves in-memory SealSafetyState unchanged and NEVER invokes signer!
        let state_before_fail = guard.safety_state().clone();
        journal.events.clear();
        journal.fail_next = true;
        let req_precommit = SealVoteRequest {
            kind: SealVoteKind::Precommit,
            ..req_prevote
        };
        let err_sink = guard
            .sign_and_persist_seal_vote(&chain, &req_precommit, &mut journal, |_| {
                signer_called = true;
                Vec::new()
            })
            .unwrap_err();
        assert_eq!(
            err_sink,
            VoteSafetyError::PersistFailed("injected fsync failure")
        );
        assert!(!signer_called, "signer must NEVER run when fsync fails");
        assert_eq!(
            guard.safety_state(),
            &state_before_fail,
            "state must remain unchanged when fsync fails"
        );
        assert_eq!(journal.events, vec!["fsync"]);

        // 5. After journal recovers, precommit succeeds and locks on (round=0, seal_a).
        let locked_vote = guard
            .sign_and_persist_seal_vote(&chain, &req_precommit, &mut journal, |msg| {
                kp.sign(msg).to_bytes()
            })
            .expect("precommit succeeds once journal recovers");
        assert_eq!(locked_vote.kind(), SealVoteKind::Precommit);
        assert_eq!(guard.safety_state().locked, Some((0, seal_a)));

        // 6. Lock enforcement: in round 1, prevoting seal_b without a polka unlock is refused;
        //    prevoting seal_b with valid_round = Some(0) (>= locked_round=0) is allowed.
        let bad_lock_req = SealVoteRequest {
            round: 1,
            kind: SealVoteKind::Prevote,
            seal_id: Some(seal_b),
            valid_round: None,
            ..req_prevote
        };
        assert_eq!(
            guard.can_vote(&bad_lock_req),
            Err(VoteSafetyError::LockViolation {
                locked_round: 0,
                locked_seal_id: seal_a,
            })
        );
        let unlocked_req = SealVoteRequest {
            valid_round: Some(0),
            ..bad_lock_req
        };
        assert!(guard.can_vote(&unlocked_req).is_ok());
        guard
            .sign_and_persist_seal_vote(&chain, &unlocked_req, &mut journal, |msg| {
                kp.sign(msg).to_bytes()
            })
            .expect("polka-unlocked prevote succeeds");

        // 7. Round regression (attempting round 0 after signing in round 1) is refused.
        let regressed = SealVoteRequest {
            round: 0,
            kind: SealVoteKind::Prevote,
            seal_id: Some(seal_a),
            valid_round: None,
            ..req_prevote
        };
        assert_eq!(
            guard.can_vote(&regressed),
            Err(VoteSafetyError::RoundRegression {
                highest_signed: 1,
                got: 0,
            })
        );
    }

    #[test]
    fn seal_vote_guard_verifies_strict_call_order_with_shared_trace() {
        use core::cell::RefCell;

        struct TraceJournal<'a> {
            trace: &'a RefCell<Vec<&'static str>>,
        }
        impl DurableVoteJournal for TraceJournal<'_> {
            type Error = &'static str;
            fn persist_and_fsync(&mut self, _encoded_state: &[u8]) -> Result<(), Self::Error> {
                self.trace.borrow_mut().push("fsync");
                Ok(())
            }
        }

        let trace = RefCell::new(Vec::new());
        let mut journal = TraceJournal { trace: &trace };
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x33; 32]);
        let mut guard = SealVoteSafetyGuard::new(EpochId(1));

        let req = SealVoteRequest {
            epoch: EpochId(1),
            round: 0,
            kind: SealVoteKind::Prevote,
            seal_id: Some(Hash32([0x55; 32])),
            valid_round: None,
            state_root: Hash32([0x66; 32]),
            validator: kp.address(),
            reported_unix: None,
            wide_state_commitment: None,
        };
        let _token = guard
            .sign_and_persist_seal_vote(&chain, &req, &mut journal, |msg| {
                trace.borrow_mut().push("sign");
                kp.sign(msg).to_bytes()
            })
            .expect("ok");
        assert_eq!(*trace.borrow(), vec!["fsync", "sign"]);
    }

    #[test]
    fn dag_vote_guard_enforces_write_before_sign_and_single_vote_per_wave_and_round() {
        use core::cell::RefCell;

        struct TraceJournal<'a> {
            trace: &'a RefCell<Vec<&'static str>>,
            last_bytes: Vec<u8>,
            fail_next: bool,
        }
        impl DurableVoteJournal for TraceJournal<'_> {
            type Error = &'static str;
            fn persist_and_fsync(&mut self, encoded_state: &[u8]) -> Result<(), Self::Error> {
                self.trace.borrow_mut().push("fsync");
                if self.fail_next {
                    self.fail_next = false;
                    return Err("dag journal disk full");
                }
                self.last_bytes = encoded_state.to_vec();
                Ok(())
            }
        }

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);
        let validator = kp.address();
        let anchor_a = Hash32([0xa1; 32]);
        let batch_a = Hash32([0xb1; 32]);
        let batch_b = Hash32([0xb2; 32]);

        let trace = RefCell::new(Vec::new());
        let mut journal = TraceJournal {
            trace: &trace,
            last_bytes: Vec::new(),
            fail_next: false,
        };
        let mut guard = DagVoteSafetyGuard::new(EpochId(9));

        // 1. Order vote enforces ["fsync", "sign"] strict ordering.
        let req = DagVoteRequest {
            epoch: EpochId(9),
            wave: 2,
            anchor_id: anchor_a,
            batch_digest: batch_a,
            validator,
        };
        let token = guard
            .sign_and_persist_dag_vote(&chain, &req, &mut journal, |msg| {
                trace.borrow_mut().push("sign");
                kp.sign(msg.as_bytes()).to_bytes()
            })
            .expect("dag order vote succeeds");
        assert_eq!(*trace.borrow(), vec!["fsync", "sign"]);
        assert_eq!(token.epoch(), EpochId(9));
        assert_eq!(token.wave(), 2);
        assert_eq!(token.anchor_id(), anchor_a);
        assert_eq!(token.batch_digest(), batch_a);

        // Reload round-trip preserves exact state.
        let reloaded = DagVoteSafetyGuard::from_persisted_bytes(&journal.last_bytes)
            .expect("decodable persisted dag safety state");
        assert_eq!(reloaded, guard);

        // 2. Equivocating on same (epoch=9, wave=2) with different batch_digest is rejected.
        trace.borrow_mut().clear();
        let bad_req = DagVoteRequest {
            batch_digest: batch_b,
            ..req
        };
        let err = guard
            .sign_and_persist_dag_vote(&chain, &bad_req, &mut journal, |_| {
                trace.borrow_mut().push("sign");
                Vec::new()
            })
            .unwrap_err();
        assert!(matches!(err, VoteSafetyError::Equivocation { .. }));
        assert!(trace.borrow().is_empty());

        // 3. Sink failure on a new wave rolls back without invoking signer.
        let state_before = guard.safety_state().clone();
        journal.fail_next = true;
        let wave3_req = DagVoteRequest { wave: 3, ..req };
        let err_sink = guard
            .sign_and_persist_dag_vote(&chain, &wave3_req, &mut journal, |_| {
                trace.borrow_mut().push("sign");
                Vec::new()
            })
            .unwrap_err();
        assert_eq!(
            err_sink,
            VoteSafetyError::PersistFailed("dag journal disk full")
        );
        assert_eq!(*trace.borrow(), vec!["fsync"]);
        assert_eq!(guard.safety_state(), &state_before);

        // 4. Authored DAG vertex per (epoch, round) enforces the exact same invariant.
        trace.borrow_mut().clear();
        let v1 = Hash32([0xc1; 32]);
        let v2 = Hash32([0xc2; 32]);
        let pv = guard
            .sign_and_persist_dag_vertex(EpochId(9), 0, v1, &mut journal, |id| {
                trace.borrow_mut().push("sign");
                kp.sign(id.as_bytes()).to_bytes()
            })
            .expect("authored round 0");
        assert_eq!(*trace.borrow(), vec!["fsync", "sign"]);
        assert_eq!(pv.vertex_id(), v1);

        trace.borrow_mut().clear();
        let err_v = guard
            .sign_and_persist_dag_vertex(EpochId(9), 0, v2, &mut journal, |_| {
                trace.borrow_mut().push("sign");
                Vec::new()
            })
            .unwrap_err();
        assert!(matches!(err_v, VoteSafetyError::Equivocation { .. }));
        assert!(trace.borrow().is_empty());

        // 5. Epoch mismatch and monotonic advance_epoch checks.
        assert!(matches!(
            guard.advance_epoch(EpochId(9), &mut journal),
            Err(VoteSafetyError::EpochMismatch { .. })
        ));
        guard
            .advance_epoch(EpochId(10), &mut journal)
            .expect("advance epoch 9 -> 10");
        assert_eq!(guard.epoch(), EpochId(10));
        assert!(guard.safety_state().authored_rounds.is_empty());
        assert!(guard.safety_state().order_votes.is_empty());
    }
}
