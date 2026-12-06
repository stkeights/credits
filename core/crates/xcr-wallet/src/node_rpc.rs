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

//! Calls that ask a node about itself or the chain: status, telemetry, light-client balance
//! proofs, supply, admin requests and the Mainnet genesis unlock.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_types::{Address, Amount, Hash32};
use xcr_zk::{StateInclusionProof, StateLeaf};

use crate::wallet_file::{cli_read_activity_history, load_wallet_seed};

pub(crate) const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Sends one request to a node and waits for its answer: [`xcr_net_link::rpc_call`], and the one
/// place every request this crate makes goes through. A wallet opened with its duress PIN
/// raises its silent SOS from here ([`crate::silent_sos::observe`]), whichever function sent
/// the request, so no way of moving money can be added that forgets to.
pub(crate) fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let response = xcr_net_link::rpc_call(node_addr, request, timeout);
    if let Ok(response) = &response {
        crate::silent_sos::observe(node_addr, request, response);
    }
    response
}

/// [`xcr_net_link::PersistentRpcChannel`], with every call passed through the same place as
/// [`rpc_call`].
pub(crate) struct PersistentRpcChannel {
    inner: xcr_net_link::PersistentRpcChannel,
    node_addr: SocketAddr,
}

impl PersistentRpcChannel {
    pub(crate) fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: xcr_net_link::PersistentRpcChannel::connect(node_addr)?,
            node_addr,
        })
    }

    pub(crate) fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let response = self.inner.call(request, timeout);
        if let Ok(response) = &response {
            crate::silent_sos::observe(self.node_addr, request, response);
        }
        response
    }
}

/// Builds a tax CSV from the wallet's encrypted local history, optionally for one UTC year.
/// Returns the CSV and how many payments it lists. Reads only local files.
pub fn cli_tax_export(wallet_path: &WalletFile, year: Option<i64>) -> io::Result<(String, usize)> {
    let entries = cli_read_activity_history(wallet_path)?;
    let csv = xcr_sdk::tax_csv(&entries, year);
    let rows = csv.lines().count().saturating_sub(1);
    Ok((csv, rows))
}

/// Queries live node status (`epoch`, `circulating_supply`, `state_root`, etc.) over UDP.
pub fn cli_get_status(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)
}

/// Queries extended live node telemetry (`connected_peers`, `active_miners`, etc.) over UDP,
/// falling back to `GetStatus` on older nodes.
pub fn cli_get_telemetry(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    if let Ok(resp @ NodeRpcResponse::NetworkTelemetry { .. }) = rpc_call(
        node_addr,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(2_000),
    ) {
        return Ok(resp);
    }
    cli_get_status(node_addr)
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// against a caller-pinned `expected_state_root` (such as `MobileLightClient::latest_state_root`
/// or a peer-corroborated `AuthenticatedStateTree` root).
pub fn cli_verify_light_balance_against_root(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    expected_state_root: Hash32,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    if expected_state_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to verify LightAccountProof against all-zero state root",
        ));
    }
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::account_keypair(&master);
    let address = kp.address();
    verify_light_account_for_address(address, node_addr, Some(expected_state_root))
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// so a lightweight wallet never blindly trusts an RPC node's reported balance.
///
/// Cross-checks that `GetStatus` exposes a live non-zero `state_root` and bounds the reported
/// balance against `circulating_supply`, while rejecting any `Hash32::ZERO` `authenticated_root`.
/// Call [`cli_verify_light_balance_against_root`] when pinning to a quorum-certified header root.
pub fn cli_verify_light_balance(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::account_keypair(&master);
    let address = kp.address();

    let (status_root, mut max_supply) = query_live_status_root_and_supply(node_addr)?;
    if status_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: node GetStatus returned an uninitialized all-zero state_root",
        ));
    }

    let verified = verify_light_account_for_address(address, node_addr, None)?;
    if verified.1 > max_supply {
        let (retry_root, retry_supply) = query_live_status_root_and_supply(node_addr)?;
        if retry_root == Hash32::ZERO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: node GetStatus returned an uninitialized all-zero state_root",
            ));
        }
        max_supply = retry_supply;
        if verified.1 > max_supply {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: LightAccountProof balance exceeds node GetStatus circulating_supply!",
            ));
        }
    }
    Ok(verified)
}

fn query_live_status_root_and_supply(node_addr: SocketAddr) -> io::Result<(Hash32, Amount)> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status {
            state_root,
            circulating_supply,
            ..
        }
        | NodeRpcResponse::NetworkTelemetry {
            state_root,
            circulating_supply,
            ..
        } => Ok((state_root, circulating_supply)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus reply: {other:?}"),
        )),
    }
}

fn verify_light_account_for_address(
    address: Address,
    node_addr: SocketAddr,
    expected_root: Option<Hash32>,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    verify_light_account_proof_response(address, resp, expected_root)
}

fn verify_light_account_proof_response(
    address: Address,
    resp: NodeRpcResponse,
    expected_root: Option<Hash32>,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account not present in node's AuthenticatedStateTree",
        ));
    };

    if authenticated_root == Hash32::ZERO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned all-zero authenticated_root!",
        ));
    }
    if let Some(expected) = expected_root
        && authenticated_root != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: untrusted RPC returned authenticated_root {authenticated_root}, expected {expected}!"
            ),
        ));
    }

    let branch = StateInclusionProof::from_bytes(&inclusion_proof_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed StateInclusionProof bytes",
        )
    })?;
    let leaf = StateLeaf {
        address,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
    };
    if !branch.verify(&leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned forged balance failing Merkle verification!",
        ));
    }
    Ok((
        address,
        balance,
        nonce,
        inclusion_proof_bytes.len(),
        authenticated_root,
    ))
}

/// Wraps an operator RPC request in `NodeRpcRequest::WithAdminToken` using the node's
/// `<data_dir>/admin.cookie` secret.
pub fn wrap_admin_rpc(node_addr: SocketAddr, inner: NodeRpcRequest) -> io::Result<NodeRpcRequest> {
    let token = xcr_sdk::resolve_admin_token_for_node(node_addr).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing admin.cookie for local node (set --admin-cookie <path> or XCR_ADMIN_COOKIE)",
        )
    })?;
    Ok(NodeRpcRequest::WithAdminToken {
        token,
        inner: Box::new(inner),
    })
}

/// Sends a graceful `ShutdownDaemon` RPC command to `node_addr`.
pub fn cli_shutdown_daemon(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let req = wrap_admin_rpc(node_addr, NodeRpcRequest::ShutdownDaemon)?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Queries a validator via `InspectQuery` and cryptographically verifies any returned `<256B`
/// Merkle `StateInclusionProof`.
pub fn cli_inspect_query(
    node_addr: SocketAddr,
    query: &str,
) -> io::Result<(NodeRpcResponse, bool)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: query.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let merkle_ok = inspect_response_merkle_verified(&resp);
    Ok((resp, merkle_ok))
}

fn inspect_response_merkle_verified(resp: &NodeRpcResponse) -> bool {
    match resp {
        NodeRpcResponse::InspectResult {
            kind: 1,
            address,
            balance,
            nonce,
            daily_limit,
            daily_spent,
            current_day,
            authenticated_root,
            inclusion_proof_bytes,
            ..
        } => {
            *authenticated_root != Hash32::ZERO
                && StateInclusionProof::from_bytes(inclusion_proof_bytes).is_some_and(|branch| {
                    branch.verify(
                        &StateLeaf {
                            address: *address,
                            balance: *balance,
                            nonce: *nonce,
                            daily_limit: *daily_limit,
                            daily_spent: *daily_spent,
                            current_day: *current_day,
                        },
                        authenticated_root,
                    )
                })
        }
        // `kind: 2` reports a finalized transaction summary without a Merkle inclusion branch.
        NodeRpcResponse::InspectResult { kind: 2, .. } => false,
        _ => false,
    }
}

pub fn cli_supply_check(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetSupplyAndContractsSummary,
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Unlocks Mainnet `Epoch 0` on a local loopback `--mainnet` standby peer once the first
/// post-`2027-01-01T00:00:00Z` Bitcoin block hash (`64` hex chars) has been observed.
pub fn cli_unlock_mainnet_genesis(
    btc_block_hash_hex: &str,
    public_headline: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let clean_hex = btc_block_hash_hex.trim().to_ascii_lowercase();
    if clean_hex.len() != 64 || !clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bitcoin block hash must be 64 hexadecimal characters",
        ));
    }
    let headline = if public_headline.trim().is_empty() {
        format!("2027-01-01 00:00 UTC — Credits (XCR) Fair Open Genesis (BTC {clean_hex})")
    } else {
        public_headline.trim().to_owned()
    };
    let req = wrap_admin_rpc(
        node_addr,
        NodeRpcRequest::UnlockMainnetGenesis {
            btc_block_hash_hex: clean_hex,
            public_headline: headline,
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::EpochId;
    use xcr_zk::AuthenticatedStateTree;

    #[test]
    fn inspect_kind_2_is_unverified_and_light_proof_enforces_pinned_non_zero_root() {
        let tx_inspect = NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex: "aa".repeat(32),
            address: Address::default(),
            balance: Amount::ZERO,
            nonce: 0,
            daily_limit: Amount::ZERO,
            daily_spent: Amount::ZERO,
            current_day: 0,
            epoch: EpochId(1),
            authenticated_root: Hash32::from_bytes([0x11; 32]),
            inclusion_proof_bytes: Vec::new(),
        };
        assert!(!inspect_response_merkle_verified(&tx_inspect));

        let addr = Address::from_bytes([0x42; 32]);
        let leaf = StateLeaf {
            address: addr,
            balance: Amount::from_credits(25).unwrap(),
            nonce: 3,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
        };
        let tree = AuthenticatedStateTree::build(vec![leaf]);
        let (_, branch) = tree.prove(&addr).unwrap();
        let good_resp = NodeRpcResponse::LightAccountProof {
            found: true,
            authenticated_root: tree.root(),
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            inclusion_proof_bytes: branch.to_bytes(),
        };

        // Matches trusted root:
        let (_, bal, nonce, _, root) =
            verify_light_account_proof_response(addr, good_resp.clone(), Some(tree.root()))
                .unwrap();
        assert_eq!(bal, leaf.balance);
        assert_eq!(nonce, 3);
        assert_eq!(root, tree.root());

        // Self-consistent rogue tree root != expected trusted root must fail:
        let wrong_expected = Hash32::from_bytes([0x99; 32]);
        assert!(
            verify_light_account_proof_response(addr, good_resp, Some(wrong_expected)).is_err()
        );

        // All-zero authenticated_root must fail:
        let zero_root_resp = NodeRpcResponse::LightAccountProof {
            found: true,
            authenticated_root: Hash32::ZERO,
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            inclusion_proof_bytes: branch.to_bytes(),
        };
        assert!(verify_light_account_proof_response(addr, zero_root_resp, None).is_err());
    }
}
