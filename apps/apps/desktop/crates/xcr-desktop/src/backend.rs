// SPDX-License-Identifier: AGPL-3.0-only
//! Non-blocking background backend controller, local node/miner lifecycle manager,
//! and strictly allowlisted HTTPS status/explorer feed client.

pub mod controller;
pub mod node_manager;
pub mod status_client;
pub mod wallet_rpc;
