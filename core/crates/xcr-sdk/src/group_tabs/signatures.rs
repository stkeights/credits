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

//! The payer's signature on an expense and the other members' countersignatures.

use super::*;
use xcr_crypto::Keypair;

const ROTATED_SIGNER_SCHEME_FLAG: u8 = 0x80;

/// Domain-separated signing digest used when a rotated PQ keypair (`kp.address() != account`)
/// signs a group-tab expense for canonical `account`, preventing signature re-labeling across
/// members of the same expense.
fn rotated_expense_digest(account: &Address, expense_digest: &Hash32) -> Hash32 {
    domain_hash(
        EXPENSE_DOMAIN,
        &[
            b"ROTATED_SIGNER",
            account.as_bytes(),
            expense_digest.as_bytes(),
        ],
    )
}

/// One member's signature on an entry's digest. It verifies from the public key alone, with no
/// chain state, so it can be checked offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpenseSignature {
    /// Canonical rotated account address when signed by a rotated PQ keypair whose derived
    /// address differs from the member's canonical address (`None` for unrotated accounts).
    pub account: Option<Address>,
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl ExpenseSignature {
    /// Constructs an unrotated expense signature where `pubkey.to_address()` is the signer.
    pub fn new(pubkey: PublicKey, sig: Vec<u8>) -> Self {
        Self {
            account: None,
            pubkey,
            sig,
        }
    }

    /// Constructs an expense signature for canonical `account` (storing `account: Some(account)`
    /// only when `account != pubkey.to_address()` so unrotated wire bytes stay bit-identical).
    pub fn for_account(account: Address, pubkey: PublicKey, sig: Vec<u8>) -> Self {
        let rotated = (account != pubkey.to_address()).then_some(account);
        Self {
            account: rotated,
            pubkey,
            sig,
        }
    }

    /// The address that signed.
    pub fn signer(&self) -> Address {
        self.account.unwrap_or_else(|| self.pubkey.to_address())
    }

    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        match self.account {
            Some(acct) if acct != self.pubkey.to_address() => {
                out.push((self.pubkey.scheme as u8) | ROTATED_SIGNER_SCHEME_FLAG);
                out.extend_from_slice(acct.as_bytes());
            }
            _ => {
                out.push(self.pubkey.scheme as u8);
            }
        }
        out.extend_from_slice(self.pubkey.merkle_root.as_bytes());
        put_bytes16(out, &self.sig);
    }

    pub(super) fn decode_from(r: &mut Reader<'_>) -> Option<Self> {
        let raw_scheme = r.u8()?;
        let has_rotated_account = (raw_scheme & ROTATED_SIGNER_SCHEME_FLAG) != 0;
        let scheme = SignatureScheme::from_u8(raw_scheme & !ROTATED_SIGNER_SCHEME_FLAG)?;
        let account = if has_rotated_account {
            Some(r.address()?)
        } else {
            None
        };
        let merkle_root = r.hash()?;
        let pubkey = PublicKey {
            scheme,
            merkle_root,
        };
        if let Some(acct) = account
            && (acct == pubkey.to_address() || !pubkey.scheme.is_quantum_safe_account())
        {
            return None;
        }
        let sig = r.bytes16()?;
        (!sig.is_empty() && sig.len() <= MAX_AGILE_SIG_BYTES).then(|| Self {
            account,
            pubkey,
            sig: sig.to_vec(),
        })
    }
}

/// Signs `expense` with an explicit canonical `account` and active keypair `kp` (supporting
/// rotated `SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, and Genesis `Hybrid65` accounts).
/// The account must be the expense's payer or one of its debtors.
pub fn sign_expense_with_keypair(
    account: Address,
    kp: &mut Keypair,
    expense: &Expense,
) -> Result<ExpenseSignature, TabError> {
    if !expense.required_signers()?.contains(&account) {
        return Err(TabError::NotAParty);
    }
    let pk = kp.public_key();
    let digest = expense.digest();
    let (account_opt, msg) = if account == pk.to_address() {
        (None, digest)
    } else {
        if !pk.scheme.is_quantum_safe_account() {
            return Err(TabError::BadSignature(account));
        }
        (Some(account), rotated_expense_digest(&account, &digest))
    };
    let sig = sign_self_contained(kp, msg.as_bytes());
    Ok(ExpenseSignature {
        account: account_opt,
        pubkey: pk,
        sig,
    })
}

/// Signs `expense` with the wallet's account key. The wallet must be its payer or one of its
/// debtors.
pub fn sign_expense(seed: &[u8; 32], expense: &Expense) -> Result<ExpenseSignature, TabError> {
    let mut kp = account_keypair(seed);
    let addr = kp.address();
    sign_expense_with_keypair(addr, &mut kp, expense)
}

/// An entry with the signatures collected so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExpense {
    pub expense: Expense,
    /// In ascending signer order, at most one per signer.
    pub(super) signatures: Vec<ExpenseSignature>,
}

impl SignedExpense {
    /// The entry with no signatures yet.
    pub fn new(expense: Expense) -> Self {
        Self {
            expense,
            signatures: Vec::new(),
        }
    }

    pub fn id(&self) -> Hash32 {
        self.expense.id()
    }

    pub fn signatures(&self) -> &[ExpenseSignature] {
        &self.signatures
    }

    /// Checks one signature against this entry and returns who signed.
    ///
    /// Offline verification (`active_keys == None`) FAILS CLOSED with
    /// [`TabError::RotatedKeyUnverified`] whenever a signature asserts a rotated account
    /// (`s.account.is_some()` or `s.pubkey.to_address() != signer`): self-asserted
    /// `(account, pubkey)` pairs are NEVER trusted without an authenticated on-chain active-key
    /// mapping pinning `active_keys.get(&signer) == Some(&s.pubkey)`.
    pub(super) fn check_signature_with_keys(
        &self,
        s: &ExpenseSignature,
        active_keys: Option<&BTreeMap<Address, PublicKey>>,
    ) -> Result<Address, TabError> {
        let signer = s.signer();
        if !self.expense.required_signers()?.contains(&signer) {
            return Err(TabError::WrongSigner(signer));
        }
        if s.sig.is_empty() || s.sig.len() > MAX_AGILE_SIG_BYTES {
            return Err(TabError::BadSignature(signer));
        }
        let digest = self.expense.digest();
        if s.account.is_none() && s.pubkey.to_address() == signer {
            if !verify_address_sig(&s.pubkey, &signer, &digest, &s.sig) {
                return Err(TabError::BadSignature(signer));
            }
            return Ok(signer);
        }
        // Rotated-account signature: reject malformed non-rotated/non-PQ tag, then require
        // an explicit authenticated active-key pin before accepting the signature.
        if s.pubkey.to_address() == signer || !s.pubkey.scheme.is_quantum_safe_account() {
            return Err(TabError::BadSignature(signer));
        }
        let pinned_pk = active_keys
            .and_then(|keys| keys.get(&signer))
            .ok_or(TabError::RotatedKeyUnverified(signer))?;
        if *pinned_pk != s.pubkey {
            return Err(TabError::RotatedKeyUnverified(signer));
        }
        let bound_digest = rotated_expense_digest(&signer, &digest);
        if xcr_crypto::verify_agile_signature_bytes(
            &s.pubkey,
            bound_digest.as_bytes(),
            &s.sig,
            None,
            None,
        )
        .is_err()
        {
            return Err(TabError::BadSignature(signer));
        }
        Ok(signer)
    }

    /// Checks one signature offline against this entry and returns who signed.
    /// Fails closed on any rotated-account signature; use [`Self::check_signature_with_keys`]
    /// with an authenticated on-chain active-key map for rotated members.
    pub(super) fn check_signature(&self, s: &ExpenseSignature) -> Result<Address, TabError> {
        self.check_signature_with_keys(s, None)
    }

    fn add_signature_inner(
        &mut self,
        s: ExpenseSignature,
        active_keys: Option<&BTreeMap<Address, PublicKey>>,
    ) -> Result<bool, TabError> {
        let signer = match active_keys {
            Some(keys) => self.check_signature_with_keys(&s, Some(keys))?,
            None => self.check_signature(&s)?,
        };
        match self
            .signatures
            .binary_search_by_key(&signer, ExpenseSignature::signer)
        {
            Ok(_) => Ok(false),
            Err(at) => {
                if self.signatures.iter().any(|prev| prev.pubkey == s.pubkey) {
                    return Err(TabError::BadSignature(signer));
                }
                self.signatures.insert(at, s);
                Ok(true)
            }
        }
    }

    /// Adds an unrotated signature after checking it offline. `Ok(false)` if that signer had
    /// already signed. Refuses rotated-account signatures; use [`Self::add_signature_with_keys`].
    pub fn add_signature(&mut self, s: ExpenseSignature) -> Result<bool, TabError> {
        self.add_signature_inner(s, None)
    }

    /// Adds a signature after verifying it against `active_keys` (which MUST pin
    /// `active_keys[signer] == s.pubkey` for any rotated-account signature).
    pub fn add_signature_with_keys(
        &mut self,
        s: ExpenseSignature,
        active_keys: &BTreeMap<Address, PublicKey>,
    ) -> Result<bool, TabError> {
        self.add_signature_inner(s, Some(active_keys))
    }

    /// Signs with the wallet's account key and adds the signature.
    pub fn sign(&mut self, seed: &[u8; 32]) -> Result<bool, TabError> {
        let s = sign_expense(seed, &self.expense)?;
        self.add_signature(s)
    }

    /// Signs with an explicit canonical `account` and active keypair `kp` (supporting rotated
    /// `SLH-DSA-256s` accounts) and adds the signature.
    pub fn sign_with_keypair(
        &mut self,
        account: Address,
        kp: &mut Keypair,
    ) -> Result<bool, TabError> {
        let s = sign_expense_with_keypair(account, kp, &self.expense)?;
        let pk = kp.public_key();
        if account == pk.to_address() {
            self.add_signature(s)
        } else {
            let mut own = BTreeMap::new();
            own.insert(account, pk);
            self.add_signature_with_keys(s, &own)
        }
    }

    fn merge_inner(
        &mut self,
        other: &SignedExpense,
        active_keys: Option<&BTreeMap<Address, PublicKey>>,
    ) -> Result<usize, TabError> {
        if other.id() != self.id() {
            return Err(TabError::WrongGroup);
        }
        let mut merged = self.clone();
        let mut added = 0;
        for s in &other.signatures {
            if merged.add_signature_inner(s.clone(), active_keys)? {
                added += 1;
            }
        }
        *self = merged;
        Ok(added)
    }

    /// Takes in the signatures another copy of the same entry has, and returns how many were
    /// new. Fails closed on rotated-account signatures; use [`Self::merge_with_keys`].
    pub fn merge(&mut self, other: &SignedExpense) -> Result<usize, TabError> {
        self.merge_inner(other, None)
    }

    /// Takes in the signatures another copy of the same entry has, verifying any rotated-account
    /// signatures against `active_keys`.
    pub fn merge_with_keys(
        &mut self,
        other: &SignedExpense,
        active_keys: &BTreeMap<Address, PublicKey>,
    ) -> Result<usize, TabError> {
        self.merge_inner(other, Some(active_keys))
    }

    /// Who still has to sign, in ascending address order.
    pub fn missing_signers(&self) -> Result<Vec<Address>, TabError> {
        let have: BTreeSet<Address> = self
            .signatures
            .iter()
            .map(ExpenseSignature::signer)
            .collect();
        let mut need = self.expense.required_signers()?;
        need.retain(|a| !have.contains(a));
        Ok(need)
    }

    /// Whether the payer and every debtor have signed.
    pub fn is_complete(&self) -> bool {
        self.missing_signers().is_ok_and(|m| m.is_empty())
    }

    fn verify_partial_inner(
        &self,
        group: &Group,
        active_keys: Option<&BTreeMap<Address, PublicKey>>,
    ) -> Result<(), TabError> {
        if self.expense.group_id != group.id {
            return Err(TabError::WrongGroup);
        }
        self.expense.validate()?;
        if !group.is_member(&self.expense.payer) {
            return Err(TabError::NotAMember(self.expense.payer));
        }
        if let Some(stranger) = self
            .expense
            .split
            .addresses()
            .into_iter()
            .find(|a| !group.is_member(a))
        {
            return Err(TabError::NotAMember(stranger));
        }
        let mut seen = BTreeSet::new();
        let mut seen_pubkeys: Vec<PublicKey> = Vec::with_capacity(self.signatures.len());
        for s in &self.signatures {
            let signer = match active_keys {
                Some(keys) => self.check_signature_with_keys(s, Some(keys))?,
                None => self.check_signature(s)?,
            };
            if !seen.insert(signer) {
                return Err(TabError::DuplicateSignature(signer));
            }
            if seen_pubkeys.contains(&s.pubkey) {
                return Err(TabError::BadSignature(signer));
            }
            seen_pubkeys.push(s.pubkey);
        }
        Ok(())
    }

    /// Checks everything except that all signatures are present: the entry is for `group`, is
    /// well-formed, names only members, and every signature on it is from the payer or a debtor,
    /// is valid, and appears once. Fails closed on rotated-account signatures; use
    /// [`Self::verify_partial_with_keys`] with authenticated active keys.
    pub fn verify_partial(&self, group: &Group) -> Result<(), TabError> {
        self.verify_partial_inner(group, None)
    }

    /// Like [`Self::verify_partial`], verifying rotated-account signatures against `active_keys`
    /// (`active_keys[signer] == s.pubkey`).
    pub fn verify_partial_with_keys(
        &self,
        group: &Group,
        active_keys: &BTreeMap<Address, PublicKey>,
    ) -> Result<(), TabError> {
        self.verify_partial_inner(group, Some(active_keys))
    }

    /// Checks the entry in full offline: [`verify_partial`](Self::verify_partial), and the payer
    /// and every debtor have signed. Fails closed on rotated-account signatures; use
    /// [`Self::verify_with_keys`].
    pub fn verify(&self, group: &Group) -> Result<(), TabError> {
        self.verify_partial(group)?;
        match self.missing_signers()?.first() {
            Some(missing) => Err(TabError::MissingSignature(*missing)),
            None => Ok(()),
        }
    }

    /// Checks the entry in full using authenticated on-chain `active_keys` for rotated members.
    pub fn verify_with_keys(
        &self,
        group: &Group,
        active_keys: &BTreeMap<Address, PublicKey>,
    ) -> Result<(), TabError> {
        self.verify_partial_with_keys(group, active_keys)?;
        match self.missing_signers()?.first() {
            Some(missing) => Err(TabError::MissingSignature(*missing)),
            None => Ok(()),
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bytes16(&mut out, &self.expense.encode());
        out.push(self.signatures.len() as u8);
        for s in &self.signatures {
            s.encode_into(&mut out);
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let mut r = Reader::new(raw);
        let expense = Expense::decode(r.bytes16().ok_or(TabError::BadCode)?)?;
        let count = usize::from(r.u8().ok_or(TabError::BadCode)?);
        if count > MAX_GROUP_MEMBERS {
            return Err(TabError::BadCode);
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(ExpenseSignature::decode_from(&mut r).ok_or(TabError::BadCode)?);
        }
        if !r.done() {
            return Err(TabError::BadCode);
        }
        signatures.sort_by_key(ExpenseSignature::signer);
        Ok(Self {
            expense,
            signatures,
        })
    }

    /// The entry and its signatures so far as one code. What it decodes to is checked with
    /// [`verify`](Self::verify) or [`verify_partial`](Self::verify_partial) before use.
    pub fn to_code(&self) -> String {
        format!("{GROUP_EXPENSE_PREFIX}{}", b64url_encode(&self.encode()))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        Self::decode(&code_body(code, GROUP_EXPENSE_PREFIX)?)
    }
}

/// One member's signature on one entry, as a code short enough to send back by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Countersignature {
    pub group_id: Hash32,
    pub entry_id: Hash32,
    pub signature: ExpenseSignature,
}

impl Countersignature {
    /// Signs `expense` with the wallet's account key.
    pub fn sign(seed: &[u8; 32], expense: &Expense) -> Result<Self, TabError> {
        Ok(Self {
            group_id: expense.group_id,
            entry_id: expense.id(),
            signature: sign_expense(seed, expense)?,
        })
    }

    /// Signs `expense` with an explicit canonical `account` and active keypair `kp` (supporting
    /// rotated `SLH-DSA-256s` accounts).
    pub fn sign_with_keypair(
        account: Address,
        kp: &mut Keypair,
        expense: &Expense,
    ) -> Result<Self, TabError> {
        Ok(Self {
            group_id: expense.group_id,
            entry_id: expense.id(),
            signature: sign_expense_with_keypair(account, kp, expense)?,
        })
    }

    pub fn to_code(&self) -> String {
        let mut raw = Vec::with_capacity(100 + self.signature.sig.len());
        raw.push(FORMAT_VERSION);
        raw.extend_from_slice(self.group_id.as_bytes());
        raw.extend_from_slice(self.entry_id.as_bytes());
        self.signature.encode_into(&mut raw);
        format!("{GROUP_SIGNATURE_PREFIX}{}", b64url_encode(&raw))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        let raw = code_body(code, GROUP_SIGNATURE_PREFIX)?;
        let read = || -> Option<Self> {
            let mut r = Reader::new(&raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let group_id = r.hash()?;
            let entry_id = r.hash()?;
            let signature = ExpenseSignature::decode_from(&mut r)?;
            r.done().then_some(Self {
                group_id,
                entry_id,
                signature,
            })
        };
        read().ok_or(TabError::BadCode)
    }
}
