// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Durable file-backed persistence for unsettled stream vouchers, open channels, and queued income.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use xcr_primitives::Hash32;
use xcr_sdk::PayChanVoucher;

use crate::channel_accounting::{OpenChannel, StreamIncome};
use crate::stream_server::{MAX_KNOWN_CHANNELS, MAX_PENDING_SETTLEMENTS, MAX_QUEUED_INCOME};

pub(crate) struct StreamStore {
    dir: Option<PathBuf>,
}

impl StreamStore {
    pub(crate) fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    pub(crate) fn load(
        &self,
    ) -> (
        BTreeMap<Hash32, PayChanVoucher>,
        BTreeMap<Hash32, OpenChannel>,
        VecDeque<StreamIncome>,
    ) {
        let mut pending = BTreeMap::new();
        let mut open_channels = BTreeMap::new();
        let mut income = VecDeque::new();
        if let Some(dir) = &self.dir
            && let Ok(entries) = std::fs::read_dir(dir)
        {
            let most = MAX_PENDING_SETTLEMENTS + MAX_KNOWN_CHANNELS + MAX_QUEUED_INCOME;
            for entry in entries.flatten().take(most * 2) {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if name.ends_with(".voucher") {
                    if let Some(v) = PayChanVoucher::from_uri(&text)
                        && pending.len() < MAX_PENDING_SETTLEMENTS
                    {
                        pending.insert(v.channel_id, v);
                    }
                } else if let Some(hex) = name.strip_suffix(".channel") {
                    if let Some(id) = xcr_sdk::hex_decode_array::<32>(hex).map(Hash32)
                        && let Some(ch) = OpenChannel::from_line(&text)
                        && open_channels.len() < MAX_KNOWN_CHANNELS
                    {
                        open_channels.insert(id, ch);
                    }
                } else if let Some(paid) = StreamIncome::from_file(&name, &text)
                    && income.len() < MAX_QUEUED_INCOME
                {
                    income.push_back(paid);
                }
            }
        }
        (pending, open_channels, income)
    }

    pub(crate) fn write_voucher(&self, voucher: &PayChanVoucher) -> io::Result<()> {
        match self.path(&format!("{}.voucher", voucher.channel_id.to_hex())) {
            Some(path) => Self::write_file(&path, &voucher.to_uri()),
            None => Ok(()),
        }
    }

    pub(crate) fn write_channel(&self, channel_id: &Hash32, line: &str) -> io::Result<()> {
        match self.path(&format!("{}.channel", channel_id.to_hex())) {
            Some(path) => Self::write_file(&path, line),
            None => Ok(()),
        }
    }

    pub(crate) fn remove_channel(&self, channel_id: &Hash32) -> io::Result<()> {
        self.remove_file(&format!("{}.channel", channel_id.to_hex()))
    }

    pub(crate) fn write_income(&self, income: &StreamIncome) -> io::Result<()> {
        match self.path(&income.file_name()) {
            Some(path) => {
                let line = format!("{} {}", income.amount.bits(), income.resource);
                Self::write_file(&path, &line)
            }
            None => Ok(()),
        }
    }

    pub(crate) fn remove_income(&self, income: &StreamIncome) -> io::Result<()> {
        self.remove_file(&income.file_name())
    }

    pub(crate) fn remove_voucher(&self, channel_id: &Hash32) -> io::Result<()> {
        self.remove_file(&format!("{}.voucher", channel_id.to_hex()))
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(name))
    }

    fn remove_file(&self, name: &str) -> io::Result<()> {
        match self.path(name) {
            Some(path) => match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
            None => Ok(()),
        }
    }

    /// Writes `text` to `path` durably and atomically (`sync_all` + rename, owner-only on Unix).
    fn write_file(path: &Path, text: &str) -> io::Result<()> {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        if let Some(dir) = dir {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Some(dir) = dir {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Amount;

    #[test]
    fn write_channel_surfaces_io_errors_instead_of_swallowing() {
        let blocked = std::env::temp_dir().join(format!(
            "xcr_gw_stream_persist_blocked_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&blocked);
        let _ = std::fs::remove_dir_all(&blocked);
        // A plain file where the store expects a directory: create_dir_all / write must fail.
        std::fs::write(&blocked, b"not-a-dir").unwrap();
        let store = StreamStore::new(Some(blocked.clone()));
        let id = Hash32::from_bytes([0xab; 32]);
        let err = store
            .write_channel(&id, "1 resource")
            .expect_err("write into a file-as-dir must fail");
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        let income = StreamIncome {
            channel_id: id,
            resource: "r".into(),
            amount: Amount::from_bits(1),
            cumulative_bits: 1,
        };
        assert!(store.write_income(&income).is_err());
        let _ = std::fs::remove_file(&blocked);
    }
}
