// SPDX-License-Identifier: Apache-2.0

//! Solana and its SPL tokens.
//!
//! Everything here works offline: it builds and signs transactions, and the network layer
//! fetches the recent blockhash and broadcasts the result.

pub mod address;
pub mod base64;
pub mod instruction;
pub mod message;
pub mod pda;
pub mod programs;
pub mod transfer;

pub use address::Pubkey;
pub use message::{Blockhash, MAX_TRANSACTION_SIZE, Message, SignedTransaction, TxError};
pub use pda::associated_token_address;
pub use transfer::{Priority, sol_transfer, spl_transfer};
