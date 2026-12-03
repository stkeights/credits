// SPDX-License-Identifier: Apache-2.0

//! More ways to pay: limited keys, covered fees, pre-signed transfers, pay buttons and
//! local-currency invoices. The logic is in `xcr_cli::payments`, shared with the desktop.

use super::Worker;
use super::shared::{mutate, now_secs, read};
use crate::core::net::Network;

impl Worker {
    pub(super) fn payments(&self, action: xcr_cli::payments::PaymentsAction) {
        use xcr_cli::payments::{PaymentsCtx, run};
        let snap = read(&self.state);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let network = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let ctx = PaymentsCtx {
            seed,
            node: self.endpoint(),
            dir: &self.paths.data(),
            network,
            now_unix: now_secs(),
        };
        // Background refreshes stay quiet when they fail; the screen keeps what it had.
        let quiet = action.is_background();
        let mut view = snap.payments.clone();
        let res = run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.payments = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
