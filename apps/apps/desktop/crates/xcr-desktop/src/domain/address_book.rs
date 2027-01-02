// SPDX-License-Identifier: AGPL-3.0-only
//! Strictly local, wallet-encrypted Address Book (`XCR.APP.ADDRESS_BOOK.V1`).
//!
//! RADICAL PRIVACY INVARIANT:
//! - This module performs ZERO networking and imports ZERO network crates.
//! - Entries are authenticated and encrypted with `XCRWFL02` (XChaCha20-Poly1305 AEAD)
//!   via `xcr_sdk::payment_receipts::{seal_for_wallet, open_for_wallet}`.
//! - Written atomically with owner-only filesystem permissions (`xcr_secrets`).
//! - Under duress decoy mode (`AddressBookSession::duress_ephemeral == true`), the real
//!   `.contacts.xcr` file is NEVER read or written; edits remain strictly ephemeral in RAM.

use std::io;
use std::path::{Path, PathBuf};

use xcr_crypto::{domain_hash, os_random_32};
use xcr_sdk::address_check::canonical_address;
use xcr_sdk::mnemonic::word_at;
use xcr_sdk::payment_receipts::{open_for_wallet, seal_for_wallet};

/// AEAD domain-separation purpose string for `XCRWFL02` wallet-sealed address books.
pub const ADDRESS_BOOK_PURPOSE: &str = "XCR.APP.ADDRESS_BOOK.V1";

/// Current canonical schema version for the encrypted address book payload.
pub const ADDRESS_BOOK_VERSION: u32 = 1;

/// Maximum plaintext / ciphertext size accepted for a local address book (`2 MiB`).
pub const MAX_ADDRESS_BOOK_BYTES: usize = 2 * 1024 * 1024;

const BINARY_MAGIC: &[u8; 8] = b"XCRAB01\0";
const MAX_ENTRIES: usize = 4_096;
const MAX_ADDRESSES_PER_ENTRY: usize = 32;
const MAX_TAGS_PER_ENTRY: usize = 32;
const LOOKALIKE_MIN_EDGE_CHARS: usize = 4;

/// One saved payment address belonging to a local contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactAddress {
    pub label: String,
    pub address: String,
    pub handle: Option<String>,
    pub check_words: String,
    pub tofu_pinned: bool,
    pub verified: bool,
    pub last_used_unix_secs: Option<u64>,
}

/// One local contact entry in the wallet's private encrypted address book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBookEntry {
    pub id: String,
    pub display_name: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub addresses: Vec<ContactAddress>,
    pub created_unix_secs: u64,
    pub updated_unix_secs: u64,
}

/// Warning raised when a candidate send address looks suspiciously similar to a saved contact
/// (address-poisoning attack sharing leading and trailing characters while differing in the middle,
/// or homoglyph `@handle` spoofing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookalikeWarning {
    pub matched_contact_id: String,
    pub matched_contact_name: String,
    pub matched_address: String,
    pub reason: String,
}

/// Decrypted in-memory representation of a wallet's strictly local address book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBook {
    pub version: u32,
    pub entries: Vec<AddressBookEntry>,
}

impl Default for AddressBook {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic 4-word human check fingerprint derived from `address` via domain-separated
/// SHA-256 (`xcr_crypto::domain_hash`) over the canonicalized address string.
pub fn check_words_for_address(address: &str) -> String {
    let canon = canonical_address(address);
    let digest = domain_hash("XCR.APP.ADDRESS_BOOK.CHECK_WORDS.V1", &[canon.as_bytes()]).0;
    let bits = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    (0..4)
        .map(|i| word_at(((bits >> (11 * i)) & 0x7ff) as u16))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Computes the companion `<stem>.contacts.xcr` path for a wallet file path.
///
/// Examples:
/// - `wallet.xcr` -> `wallet.contacts.xcr`
/// - `wallet.xcr.watch` -> `wallet.contacts.xcr`
/// - `wallets/savings.wallet` -> `wallets/savings.contacts.xcr`
/// - `wallets/cold.wallet.watch` -> `wallets/cold.contacts.xcr`
pub fn address_book_path_for_wallet(wallet_path: &Path) -> PathBuf {
    let file_name = wallet_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet");
    let stem = file_name
        .strip_suffix(".wallet.watch")
        .or_else(|| file_name.strip_suffix(".xcr.watch"))
        .or_else(|| file_name.strip_suffix(".wallet"))
        .or_else(|| file_name.strip_suffix(".xcr"))
        .or_else(|| file_name.strip_suffix(".watch"))
        .or_else(|| file_name.strip_suffix(".dat"))
        .unwrap_or(file_name);
    let clean_stem = if stem.is_empty() { "wallet" } else { stem };
    let target_name = format!("{clean_stem}.contacts.xcr");
    match wallet_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(target_name),
        _ => PathBuf::from(target_name),
    }
}

impl AddressBook {
    /// Creates an empty v1 address book.
    pub fn new() -> Self {
        Self {
            version: ADDRESS_BOOK_VERSION,
            entries: Vec::new(),
        }
    }

    /// Inserts or replaces an entry by `entry.id`, automatically filling deterministic
    /// `check_words` on any address missing them and keeping entries sorted by display name.
    pub fn upsert(&mut self, mut entry: AddressBookEntry) {
        if entry.id.trim().is_empty() {
            let rnd = os_random_32();
            entry.id = format!("ct_{}", xcr_primitives::hex_encode(&rnd[..8]));
        }
        for addr in &mut entry.addresses {
            if addr.check_words.trim().is_empty() && !addr.address.trim().is_empty() {
                addr.check_words = check_words_for_address(&addr.address);
            }
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.id == entry.id) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
        self.entries.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    /// Removes the contact with matching `id`, returning `true` if one was removed.
    pub fn delete(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() < before
    }

    /// Finds the first contact holding `addr` (canonicalized comparison on address or handle).
    pub fn find_by_address(&self, addr: &str) -> Option<&AddressBookEntry> {
        let target = canonical_address(addr);
        if target.is_empty() {
            return None;
        }
        self.entries.iter().find(|entry| {
            entry.addresses.iter().any(|ca| {
                canonical_address(&ca.address) == target
                    || ca
                        .handle
                        .as_deref()
                        .is_some_and(|h| canonical_address(h) == target)
            })
        })
    }

    /// Case-insensitive substring search across display name, notes, tags, addresses, handles,
    /// and check words. An empty query returns all entries.
    pub fn search(&self, query: &str) -> Vec<&AddressBookEntry> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|entry| {
                entry.display_name.to_ascii_lowercase().contains(&q)
                    || entry.notes.to_ascii_lowercase().contains(&q)
                    || entry
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(&q))
                    || entry.addresses.iter().any(|a| {
                        a.label.to_ascii_lowercase().contains(&q)
                            || a.address.to_ascii_lowercase().contains(&q)
                            || a.check_words.to_ascii_lowercase().contains(&q)
                            || a.handle
                                .as_deref()
                                .is_some_and(|h| h.to_ascii_lowercase().contains(&q))
                    })
            })
            .collect()
    }

    /// Marks the specified address on `contact_id` as human-verified (and TOFU-pinned).
    pub fn mark_verified(&mut self, contact_id: &str, address: &str) -> bool {
        let target = canonical_address(address);
        let Some(entry) = self.entries.iter_mut().find(|e| e.id == contact_id) else {
            return false;
        };
        for ca in &mut entry.addresses {
            if canonical_address(&ca.address) == target {
                ca.verified = true;
                ca.tofu_pinned = true;
                return true;
            }
        }
        false
    }

    /// Checks whether `candidate_addr` is an address-poisoning lookalike of any saved contact.
    ///
    /// - Exact matches to a saved contact return `None`.
    /// - Addresses sharing 4+ leading and 4+ trailing payload characters with a saved contact
    ///   while differing in the middle return `Some(LookalikeWarning)`.
    /// - Handles (`@...`) that match a saved contact handle after folding confusable characters
    ///   (`0`/`o`, `1`/`l`/`i`, `rn`/`m`, `vv`/`w`, etc.) return `Some(LookalikeWarning)`.
    pub fn detect_lookalike(&self, candidate_addr: &str) -> Option<LookalikeWarning> {
        let target = canonical_address(candidate_addr);
        if target.is_empty() || self.find_by_address(&target).is_some() {
            return None;
        }

        let (cand_kind, cand_body) = split_address_kind(&target);

        for entry in &self.entries {
            for saved in &entry.addresses {
                if let Some(reason) = compare_lookalike(
                    cand_kind,
                    cand_body,
                    &target,
                    &canonical_address(&saved.address),
                ) {
                    return Some(LookalikeWarning {
                        matched_contact_id: entry.id.clone(),
                        matched_contact_name: entry.display_name.clone(),
                        matched_address: saved.address.clone(),
                        reason,
                    });
                }
                if let Some(ref saved_handle) = saved.handle
                    && let Some(reason) = compare_lookalike(
                        cand_kind,
                        cand_body,
                        &target,
                        &canonical_address(saved_handle),
                    )
                {
                    return Some(LookalikeWarning {
                        matched_contact_id: entry.id.clone(),
                        matched_contact_name: entry.display_name.clone(),
                        matched_address: saved_handle.clone(),
                        reason,
                    });
                }
            }
        }
        None
    }

    /// Encodes the address book into a deterministic binary representation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(BINARY_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        let entry_count = self.entries.len().min(MAX_ENTRIES) as u32;
        out.extend_from_slice(&entry_count.to_le_bytes());
        for entry in self.entries.iter().take(MAX_ENTRIES) {
            push_str(&mut out, &entry.id);
            push_str(&mut out, &entry.display_name);
            push_str(&mut out, &entry.notes);
            let tag_count = entry.tags.len().min(MAX_TAGS_PER_ENTRY) as u32;
            out.extend_from_slice(&tag_count.to_le_bytes());
            for tag in entry.tags.iter().take(MAX_TAGS_PER_ENTRY) {
                push_str(&mut out, tag);
            }
            let addr_count = entry.addresses.len().min(MAX_ADDRESSES_PER_ENTRY) as u32;
            out.extend_from_slice(&addr_count.to_le_bytes());
            for addr in entry.addresses.iter().take(MAX_ADDRESSES_PER_ENTRY) {
                push_str(&mut out, &addr.label);
                push_str(&mut out, &addr.address);
                push_opt_str(&mut out, addr.handle.as_deref());
                push_str(&mut out, &addr.check_words);
                let flags = u8::from(addr.tofu_pinned) | (u8::from(addr.verified) << 1);
                out.push(flags);
                match addr.last_used_unix_secs {
                    Some(ts) => {
                        out.push(1);
                        out.extend_from_slice(&ts.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            out.extend_from_slice(&entry.created_unix_secs.to_le_bytes());
            out.extend_from_slice(&entry.updated_unix_secs.to_le_bytes());
        }
        out
    }

    /// Decodes a deterministic binary address book payload.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let mut reader = BinReader::new(raw);
        let magic = reader.take(8)?;
        if magic != BINARY_MAGIC {
            return Err("Invalid address book header magic.".to_owned());
        }
        let version = reader.read_u32()?;
        if version != ADDRESS_BOOK_VERSION {
            return Err(format!("Unsupported address book version {version}."));
        }
        let entry_count = reader.read_u32()? as usize;
        if entry_count > MAX_ENTRIES {
            return Err("Address book exceeds maximum entry count.".to_owned());
        }
        let mut entries = Vec::with_capacity(entry_count.min(256));
        for _ in 0..entry_count {
            let id = reader.read_str()?;
            let display_name = reader.read_str()?;
            let notes = reader.read_str()?;
            let tag_count = reader.read_u32()? as usize;
            if tag_count > MAX_TAGS_PER_ENTRY {
                return Err("Address book entry exceeds maximum tag count.".to_owned());
            }
            let mut tags = Vec::with_capacity(tag_count);
            for _ in 0..tag_count {
                tags.push(reader.read_str()?);
            }
            let addr_count = reader.read_u32()? as usize;
            if addr_count > MAX_ADDRESSES_PER_ENTRY {
                return Err("Address book entry exceeds maximum address count.".to_owned());
            }
            let mut addresses = Vec::with_capacity(addr_count);
            for _ in 0..addr_count {
                let label = reader.read_str()?;
                let address = reader.read_str()?;
                let handle = reader.read_opt_str()?;
                let mut check_words = reader.read_str()?;
                if check_words.is_empty() && !address.is_empty() {
                    check_words = check_words_for_address(&address);
                }
                let flags = reader.read_u8()?;
                let tofu_pinned = (flags & 1) != 0;
                let verified = (flags & 2) != 0;
                let last_used_unix_secs = match reader.read_u8()? {
                    0 => None,
                    1 => Some(reader.read_u64()?),
                    _ => return Err("Malformed address book timestamp flag.".to_owned()),
                };
                addresses.push(ContactAddress {
                    label,
                    address,
                    handle,
                    check_words,
                    tofu_pinned,
                    verified,
                    last_used_unix_secs,
                });
            }
            let created_unix_secs = reader.read_u64()?;
            let updated_unix_secs = reader.read_u64()?;
            entries.push(AddressBookEntry {
                id,
                display_name,
                notes,
                tags,
                addresses,
                created_unix_secs,
                updated_unix_secs,
            });
        }
        if !reader.is_eof() {
            return Err("Unexpected trailing bytes in address book payload.".to_owned());
        }
        Ok(Self { version, entries })
    }

    /// Exports a canonical JSON string for strictly local user-initiated backup.
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::from("{\"version\":");
        out.push_str(&self.version.to_string());
        out.push_str(",\"entries\":[");
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, &entry.id);
            out.push_str(",\"display_name\":");
            push_json_str(&mut out, &entry.display_name);
            out.push_str(",\"notes\":");
            push_json_str(&mut out, &entry.notes);
            out.push_str(",\"tags\":[");
            for (ti, tag) in entry.tags.iter().enumerate() {
                if ti > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, tag);
            }
            out.push_str("],\"addresses\":[");
            for (ai, ca) in entry.addresses.iter().enumerate() {
                if ai > 0 {
                    out.push(',');
                }
                out.push_str("{\"label\":");
                push_json_str(&mut out, &ca.label);
                out.push_str(",\"address\":");
                push_json_str(&mut out, &ca.address);
                out.push_str(",\"handle\":");
                match &ca.handle {
                    Some(h) => push_json_str(&mut out, h),
                    None => out.push_str("null"),
                }
                out.push_str(",\"check_words\":");
                push_json_str(&mut out, &ca.check_words);
                out.push_str(",\"tofu_pinned\":");
                out.push_str(if ca.tofu_pinned { "true" } else { "false" });
                out.push_str(",\"verified\":");
                out.push_str(if ca.verified { "true" } else { "false" });
                out.push_str(",\"last_used_unix_secs\":");
                match ca.last_used_unix_secs {
                    Some(ts) => out.push_str(&ts.to_string()),
                    None => out.push_str("null"),
                }
                out.push('}');
            }
            out.push_str("],\"created_unix_secs\":");
            out.push_str(&entry.created_unix_secs.to_string());
            out.push_str(",\"updated_unix_secs\":");
            out.push_str(&entry.updated_unix_secs.to_string());
            out.push('}');
        }
        out.push_str("]}");
        out
    }

    /// Seals this address book with `XCRWFL02` (XChaCha20-Poly1305 AEAD) under
    /// `ADDRESS_BOOK_PURPOSE` and writes it atomically with owner-only permissions.
    pub fn save_encrypted(&self, path: &Path, wallet_secret: &[u8]) -> Result<(), String> {
        let mut plain = self.to_bytes();
        if plain.len() > MAX_ADDRESS_BOOK_BYTES {
            xcr_secrets::wipe_vec(&mut plain);
            return Err("Address book exceeds 2 MiB size limit.".to_owned());
        }
        let mut key = derive_wallet_key_32(wallet_secret)?;
        let mut entropy = os_random_32();
        let sealed = seal_for_wallet(&key, ADDRESS_BOOK_PURPOSE, &plain, entropy);
        xcr_secrets::wipe_vec(&mut plain);
        xcr_secrets::zeroize_bytes(&mut key);
        xcr_secrets::zeroize_bytes(&mut entropy);

        if sealed.is_empty() {
            return Err("Failed to seal local address book with XCRWFL02 AEAD.".to_owned());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            xcr_secrets::ensure_owner_only_dir(parent)
                .map_err(|e| format!("Failed creating owner-only address book directory: {e}"))?;
        }
        xcr_secrets::write_owner_only_file(path, &sealed)
            .map_err(|e| format!("Failed writing encrypted address book: {e}"))
    }

    /// Loads and decrypts an `XCRWFL02` wallet-sealed local address book from `path`.
    pub fn load_encrypted(path: &Path, wallet_secret: &[u8]) -> Result<Self, String> {
        let sealed = xcr_secrets::read_owner_only_file_capped(path, MAX_ADDRESS_BOOK_BYTES)
            .map_err(|e| format!("Failed reading local address book: {e}"))?;
        let mut key = derive_wallet_key_32(wallet_secret)?;
        let opened = open_for_wallet(&key, ADDRESS_BOOK_PURPOSE, &sealed);
        xcr_secrets::zeroize_bytes(&mut key);

        let mut plain = opened.ok_or_else(|| {
            "Could not decrypt local address book (wrong wallet key or tampered file).".to_owned()
        })?;
        let decoded = Self::from_bytes(&plain);
        xcr_secrets::wipe_vec(&mut plain);
        decoded
    }
}

/// Active address book session enforcing strict duress-mode isolation.
///
/// When `duress_ephemeral` is `true`, [`Self::open_for_wallet`] never reads the real
/// `.contacts.xcr` file and [`Self::save`] is a guaranteed in-memory no-op.
#[derive(Clone, Debug)]
pub struct AddressBookSession {
    pub book: AddressBook,
    pub path: Option<PathBuf>,
    pub duress_ephemeral: bool,
}

impl AddressBookSession {
    /// Creates an isolated in-memory decoy session that never touches disk.
    pub fn new_ephemeral_duress() -> Self {
        Self {
            book: AddressBook::new(),
            path: None,
            duress_ephemeral: true,
        }
    }

    /// Opens the wallet's local encrypted address book (or an empty isolated session when
    /// `duress_ephemeral` is `true`).
    pub fn open_for_wallet(
        wallet_path: &Path,
        wallet_secret: &[u8],
        duress_ephemeral: bool,
    ) -> Result<Self, String> {
        if duress_ephemeral {
            return Ok(Self::new_ephemeral_duress());
        }
        let ab_path = address_book_path_for_wallet(wallet_path);
        match std::fs::symlink_metadata(&ab_path) {
            Ok(_) => {
                let book = AddressBook::load_encrypted(&ab_path, wallet_secret)?;
                Ok(Self {
                    book,
                    path: Some(ab_path),
                    duress_ephemeral: false,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self {
                book: AddressBook::new(),
                path: Some(ab_path),
                duress_ephemeral: false,
            }),
            Err(e) => Err(format!("Failed inspecting local address book path: {e}")),
        }
    }

    /// Persists the session's address book to disk, or safely no-ops in duress decoy mode.
    pub fn save(&self, wallet_secret: &[u8]) -> Result<(), String> {
        if self.duress_ephemeral {
            return Ok(());
        }
        let Some(ref path) = self.path else {
            return Ok(());
        };
        self.book.save_encrypted(path, wallet_secret)
    }
}

fn derive_wallet_key_32(wallet_secret: &[u8]) -> Result<[u8; 32], String> {
    if wallet_secret.is_empty() {
        return Err("Wallet secret cannot be empty when sealing address book.".to_owned());
    }
    if let Ok(exact) = <[u8; 32]>::try_from(wallet_secret) {
        return Ok(exact);
    }
    Ok(domain_hash("XCR.APP.ADDRESS_BOOK.KEY_DERIVE.V1", &[wallet_secret]).0)
}

fn split_address_kind(canon: &str) -> (&str, &str) {
    for prefix in [
        "address/shielded:",
        "address/private:",
        "address:",
        "node:",
        "xcrsid1_",
        "@",
    ] {
        if let Some(rest) = canon.strip_prefix(prefix) {
            return (prefix, rest);
        }
    }
    ("", canon)
}

fn handle_skeleton(name: &str) -> String {
    let folded = name.replace("rn", "m").replace("vv", "w");
    folded
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '!' | '|' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            other => other,
        })
        .collect()
}

fn compare_lookalike(
    cand_kind: &str,
    cand_body: &str,
    cand_full: &str,
    saved_full: &str,
) -> Option<String> {
    if cand_full == saved_full || saved_full.is_empty() {
        return None;
    }
    let (saved_kind, saved_body) = split_address_kind(saved_full);
    if cand_kind != saved_kind {
        return None;
    }
    if cand_kind == "@" {
        let sk_c = handle_skeleton(cand_body);
        let sk_s = handle_skeleton(saved_body);
        if !sk_c.is_empty() && sk_c == sk_s {
            return Some(format!(
                "Handle '{cand_full}' looks visually identical to saved handle '{saved_full}'."
            ));
        }
        return None;
    }

    let edge = LOOKALIKE_MIN_EDGE_CHARS;
    if !cand_body.is_ascii()
        || !saved_body.is_ascii()
        || cand_body.len() < edge * 2 + 2
        || saved_body.len() < edge * 2 + 2
    {
        return None;
    }

    let head = &cand_body[..edge];
    let tail = &cand_body[cand_body.len() - edge..];
    if saved_body.starts_with(head) && saved_body.ends_with(tail) {
        return Some(format!(
            "Shares leading '{cand_kind}{head}' and trailing '{tail}' with a saved contact, but the middle differs — possible address-poisoning attack."
        ));
    }
    None
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u32::MAX as usize) as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            push_str(out, v);
        }
        None => out.push(0),
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct BinReader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.raw.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "Address book offset overflow.".to_owned())?;
        let slice = self
            .raw
            .get(self.pos..end)
            .ok_or_else(|| "Unexpected end of address book data.".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "Malformed u32 in address book.".to_owned())?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| "Malformed u64 in address book.".to_owned())?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        if len > 65_536 {
            return Err("String field in address book exceeds limit.".to_owned());
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| "Invalid UTF-8 string in address book.".to_owned())
    }

    fn read_opt_str(&mut self) -> Result<Option<String>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_str()?)),
            _ => Err("Malformed optional string flag in address book.".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "xcr_desktop_ab_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn sample_entry() -> AddressBookEntry {
        let addr = format!("9f2c{}b7e4", "1a2b".repeat(14));
        AddressBookEntry {
            id: "ct_alice".to_owned(),
            display_name: "Alice Mercer".to_owned(),
            notes: "Hardware cold storage partner".to_owned(),
            tags: vec!["trusted".to_owned(), "treasury".to_owned()],
            addresses: vec![ContactAddress {
                label: "Primary".to_owned(),
                address: addr,
                handle: Some("@alice.xcr".to_owned()),
                check_words: String::new(),
                tofu_pinned: true,
                verified: false,
                last_used_unix_secs: Some(1_798_761_600),
            }],
            created_unix_secs: 1_798_761_600,
            updated_unix_secs: 1_798_761_600,
        }
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_key_rejection() {
        let dir = unique_temp_dir("roundtrip");
        let wallet_path = dir.join("wallet.xcr");
        let ab_path = address_book_path_for_wallet(&wallet_path);
        assert_eq!(ab_path, dir.join("wallet.contacts.xcr"));

        let secret = [0x42u8; 32];
        let wrong_secret = [0x43u8; 32];

        let mut book = AddressBook::new();
        book.upsert(sample_entry());
        assert_eq!(book.entries.len(), 1);
        assert_eq!(book.entries[0].addresses[0].check_words.split(' ').count(), 4);

        book.save_encrypted(&ab_path, &secret)
            .expect("save encrypted address book");

        // Verify XCRWFL02 magic on disk and zero plaintext leakage.
        let raw = fs::read(&ab_path).expect("read sealed bytes");
        assert!(raw.starts_with(b"XCRWFL02"), "expected XCRWFL02 envelope");
        assert!(
            !raw.windows(5).any(|w| w == b"Alice"),
            "plaintext leaked to disk"
        );

        let loaded = AddressBook::load_encrypted(&ab_path, &secret).expect("load encrypted");
        assert_eq!(loaded, book);

        assert!(
            AddressBook::load_encrypted(&ab_path, &wrong_secret).is_err(),
            "wrong key must be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookalike_poisoning_detection_and_check_words_determinism() {
        let real_addr = format!("9f2c{}b7e4", "aaaa".repeat(14));
        let poisoned_addr = format!("9f2c{}b7e4", "ffff".repeat(14));
        let unrelated_addr = format!("1122{}3344", "5555".repeat(14));

        let w1 = check_words_for_address(&real_addr);
        let w2 = check_words_for_address(&real_addr.to_ascii_uppercase());
        let w_poison = check_words_for_address(&poisoned_addr);
        assert_eq!(w1.split(' ').count(), 4);
        assert_eq!(w1, w2);
        assert_ne!(w1, w_poison);

        let mut book = AddressBook::new();
        let mut entry = sample_entry();
        entry.addresses[0].address = real_addr.clone();
        book.upsert(entry);

        // Exact address is NOT a lookalike.
        assert!(book.detect_lookalike(&real_addr).is_none());
        assert!(book.find_by_address(&real_addr).is_some());

        // Same 4 leading + 4 trailing chars, different middle -> MUST flag!
        let warn = book
            .detect_lookalike(&poisoned_addr)
            .expect("must detect lookalike poisoning");
        assert_eq!(warn.matched_contact_id, "ct_alice");
        assert_eq!(warn.matched_contact_name, "Alice Mercer");
        assert!(warn.reason.contains("9f2c") && warn.reason.contains("b7e4"));

        // Homoglyph handle lookalike -> MUST flag!
        let handle_warn = book
            .detect_lookalike("@a1ice.xcr")
            .expect("must detect homoglyph handle");
        assert_eq!(handle_warn.matched_contact_id, "ct_alice");

        // Unrelated address -> None.
        assert!(book.detect_lookalike(&unrelated_addr).is_none());

        assert!(book.mark_verified("ct_alice", &real_addr));
        assert!(book.entries[0].addresses[0].verified);
    }

    #[test]
    fn duress_session_is_strictly_isolated_from_real_contacts_file() {
        let dir = unique_temp_dir("duress");
        let wallet_path = dir.join("wallet.xcr");
        let ab_path = address_book_path_for_wallet(&wallet_path);
        let real_secret = [0x11u8; 32];
        let decoy_secret = [0x22u8; 32];

        let mut real_book = AddressBook::new();
        real_book.upsert(sample_entry());
        real_book
            .save_encrypted(&ab_path, &real_secret)
            .expect("save real contacts");
        let before_bytes = fs::read(&ab_path).expect("read real bytes");

        // Open under duress mode: must NOT read real contacts and must start empty.
        let mut duress = AddressBookSession::open_for_wallet(&wallet_path, &decoy_secret, true)
            .expect("open duress session");
        assert!(duress.duress_ephemeral);
        assert!(duress.path.is_none());
        assert!(duress.book.entries.is_empty());

        // Mutate and save under duress: must be a no-op on disk.
        duress.book.upsert(AddressBookEntry {
            id: "ct_decoy".to_owned(),
            display_name: "Decoy Contact".to_owned(),
            notes: String::new(),
            tags: Vec::new(),
            addresses: Vec::new(),
            created_unix_secs: 1,
            updated_unix_secs: 1,
        });
        duress.save(&decoy_secret).expect("duress save no-op");

        let after_bytes = fs::read(&ab_path).expect("re-read real bytes");
        assert_eq!(
            before_bytes, after_bytes,
            "duress mode must never modify real .contacts.xcr"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn address_book_module_has_zero_network_imports() {
        let src = include_str!("address_book.rs");
        let non_test_code = src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(src);
        for forbidden in ["std::net", "xcr_p2p", "xcr_node"] {
            assert!(
                !non_test_code.contains(forbidden),
                "RADICAL PRIVACY VIOLATION: address_book.rs references forbidden network symbol `{forbidden}`"
            );
        }
    }
}
