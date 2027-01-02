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
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier       //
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

// Machine-readable licence line for the Solidity compiler and block explorers. The banner above
// spells the identifier without its colon on purpose: solc reads every
// "SPDX-License-Identifier" followed by a colon anywhere outside the code, and refuses to compile
// a file with two of them, or with one whose value is not a licence name.
// SPDX-License-Identifier: AGPL-3.0-only

// POST-LAUNCH CHANGE IMPACT: [CUSTODY-STORAGE-FROZEN] (once deployed)
// Currently unaudited and undeployed; once deployed on EVM chains, the SHA-256 HTLC preimage
// check, `_escrowId` derivation, public ABI, and L2 timelock staggers are immutable on-chain.
// See stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md.

// The compiler is pinned to the exact version the tests compile it with (package.json,
// EVM version `cancun`), so every chain gets the same runtime bytecode from the same source.
pragma solidity 0.8.38;

/// @title CreditAtomicSwap — Zero-Custody SHA-256 HTLC Counterpart for Credits (XCR)
/// @notice Enables trustless atomic swaps between ETH / ERC-20 tokens (USDC, USDT, WBTC) on any
///         EVM chain (Ethereum, Arbitrum, Base, Optimism) and Credits (`XCR`) with **zero wrapped
///         bridges, zero multisig custodians, and zero external Solidity dependencies**. The
///         contract is immutable and has no owner.
/// @dev Uses EVM precompile `0x02` (`sha256(abi.encodePacked(preimage))`) rather than `keccak256`
///      so the **exact same 32-byte preimage** unlocks both this contract and Credits' `HTLC`
///      (`xcr-cli htlc-lock` / `htlc-claim`). Credits checks `SHA-256(preimage) == hashlock` over
///      exactly 32 bytes with no domain prefix (`verify_htlc_preimage`), and so does `claim`:
///      the preimage is a `bytes32`, so a longer or shorter secret cannot be used on either side.
///
/// The rule behind the two expiries, whichever chain each leg is on: **the side that generated
/// the preimage locks first and is refunded second.** Its lock must expire well after the other
/// side's, because it alone can claim without waiting for anyone: if its own lock expired first
/// (or at the same time) it could refund that lock and still claim the other leg with the
/// preimage. The other side needs the gap between the two expiries to see the revealed
/// preimage and claim.
///
/// How wide the gap must be depends on the EVM chain. A rollup's sequencer can be down, and a
/// transaction can then reach the rollup's history hours after the time its block carries:
/// forced inclusion through Ethereum takes up to 24 hours on Arbitrum One, and an OP Stack
/// chain (Optimism, Base) can fill in up to 12 hours of its history late (its sequencing
/// window). A claim made before `expiry` by the chain's clock can therefore become visible to
/// the other side that much later, and a claim sent before `expiry` can be held out until after
/// it. So the gap between the two expiries is at least **one hour plus that window**: 1 hour on
/// Ethereum, 13 hours on Optimism or Base, 25 hours on Arbitrum One (and on any chain whose
/// window you do not know). The same rule is written in
/// https://github.com/stkeights/credits/blob/main/docs/BITCOIN_ETHEREUM_XRP.md (section 5.2) and
/// applied by the web wallet (`SwapSchedule` in
/// `xcr-web-wallet`'s `crates/xcr-web-wallet/src/live_wallet/instruments.rs`).
///
/// **Wait for finality before answering a lock or revealing the preimage.** A lock that is
/// later dropped by a reorganisation leaves whoever answered it with nothing to claim, while
/// the preimage they let out (or the leg they locked) is gone. Treat an EVM lock as confirmed
/// only once its block is finalized: on Ethereum, the `finalized` block (about 13 minutes); on a
/// rollup, once the rollup reports the block as `finalized`, which means its batch is in a
/// finalized Ethereum block. A lock on Credits is final when it is sealed.
///
/// Flow A, the EVM side makes the preimage (taker buying XCR with ETH/USDC on Arbitrum):
/// 1. Taker generates `(preimage, hashlock = sha256(preimage))` via `xcr-cli htlc-secret` and
///    locks ETH/ERC-20 here with `expiry = now + 28 hours`.
/// 2. Maker waits until that lock is finalized, checks `token`, `amount`, `recipient` (their own
///    address), `hashlock` and `expiry` in storage, then locks `XCR` on Credits to the identical
///    `hashlock` expiring at least 25 hours before it (`now + 1 hour` if they lock within the
///    first 2 hours).
/// 3. Taker claims `XCR` on Credits (`xcr-cli htlc-claim --preimage <S>`), exposing `<S>`.
/// 4. Maker calls `claim(escrowId, S)` here at once, by forced inclusion through Ethereum if the
///    sequencer is down. If abandoned, both sides call `refund` after their `expiry`.
///
/// Flow B, the Credits side makes the preimage (the gateway's `POST /api/htlc/lock`): the
/// gateway locks its own `XCR` first, for the other side's lock plus the gap plus the time the
/// offer stays open. A lock made here in answer is the **shorter** one: check the `XCR` lock on
/// Credits first, then lock here with an `expiry` that leaves the gap before the `XCR` lock
/// expires. The gateway prints the latest `expiry` it accepts. The gateway's owner claims here
/// only after this lock is finalized, and early enough that the claim lands before `expiry`.
///
/// On a rollup that lock must also run long enough for the owner to force the claim in through
/// Ethereum before `expiry`. A sequencer that holds the claim back can still include the
/// depositor's `refund`, which moves the rollup's clock past `expiry`; a transaction forced in
/// later then carries the later time and reverts with `EscrowExpired`. The owner can force the
/// claim in only once the rollup's window has passed, so the lock runs for **that window plus 2
/// hours**: 26 hours on Arbitrum One (and on any chain whose window you do not know), 14 hours
/// on Optimism or Base, 2 hours on Ethereum. The gateway prints the length it asks for
/// (`counter_lock_secs`); an answering lock shorter than that should not be claimed.
///
/// This contract cannot see the other chain. It enforces only `MIN_SWAP_DURATION` and
/// `MAX_SWAP_DURATION`, which are bounds on a single lock, not a safe pair of expiries; each
/// side checks the other's expiry before locking or claiming.
///
/// Whoever holds the preimage has a free option while both legs are locked: they can let the
/// swap lapse if the price moves against them. Short offer windows limit it; nothing on-chain
/// removes it.
///
/// Tokens. `lockErc20` reverts unless exactly `amount` arrives, so tokens that take a fee on
/// transfer, or add a bonus to it, cannot be locked and the escrow id always names the amount
/// the escrow holds. Tokens that return nothing from `transfer` (USDT) or return `false` are
/// handled. Do not lock rebasing tokens (stETH, AMPL; use a wrapped, non-rebasing form such as
/// wstETH): the contract holds every escrow of a token in one balance, so a rebase would move
/// value between escrows. A
/// token whose issuer can block addresses (USDC, USDT) or a contract recipient that rejects ETH
/// cannot grief `claim` or `refund`: if the direct push fails, the escrow still settles and
/// credits `claimableTokens[token][beneficiary]` for pull withdrawal via `withdrawClaimable` to
/// an unblocked address. ERC-777 hooks and other callbacks cannot re-enter: every state-changing
/// function holds one lock, and each escrow is closed before any tokens or ETH leave.
contract CreditAtomicSwap {
    uint8 private constant STATUS_EMPTY = 0;
    uint8 private constant STATUS_OPEN = 1;
    uint8 private constant STATUS_CLAIMED = 2;
    uint8 private constant STATUS_REFUNDED = 3;

    /// @notice Bounds on a single lock. They stop locks too short to claim from and locks that
    ///         tie funds up for months; they are not the gap between the two legs of a swap.
    uint64 public constant MIN_SWAP_DURATION = 1 hours;
    uint64 public constant MAX_SWAP_DURATION = 30 days;
    uint256 public constant MAX_TARGET_HANDLE_BYTES = 128;
    uint256 private constant PUSH_GAS_RESERVE = 120_000;
    uint256 private constant MAX_PUSH_GAS = 500_000;
    uint256 private constant BALANCE_OF_GAS = 50_000;
    uint256 private constant MIN_PUSH_GAS_LEFT = MAX_PUSH_GAS + PUSH_GAS_RESERVE + 10_000;

    /// @dev Five storage slots: `token`, `expiry` and `status` share one (20 + 8 + 1 bytes).
    struct Escrow {
        address depositor;
        address recipient;
        address token; // `address(0)` for native ETH
        uint64 expiry;
        uint8 status;
        uint256 amount;
        bytes32 hashlock; // NIST SHA-256(preimage) matching Credit `Hash32`
    }

    uint256 private _reentrancyLock = 1;
    mapping(bytes32 => Escrow) public escrows;
    /// @notice Pull-withdrawal fallback balances (`token => beneficiary => amount`, with
    ///         `address(0)` for native ETH) credited when a direct push during `claim` or
    ///         `refund` fails (for example, when `recipient` is blacklisted by USDC/USDT or is a
    ///         contract whose `receive()` reverts).
    mapping(address => mapping(address => uint256)) public claimableTokens;

    event Locked(
        bytes32 indexed escrowId,
        address indexed depositor,
        address indexed recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string xcrTargetHandleOrPocket
    );
    event Claimed(bytes32 indexed escrowId, bytes32 preimage);
    event Refunded(bytes32 indexed escrowId);
    event ClaimableCredited(
        bytes32 indexed escrowId,
        address indexed token,
        address indexed recipient,
        uint256 amount
    );
    event ClaimableWithdrawn(
        address indexed token,
        address indexed recipient,
        address indexed to,
        uint256 amount
    );

    error ReentrancyBlocked();
    error InvalidParameters();
    error EscrowAlreadyExists();
    error EscrowNotOpen();
    error InvalidSha256Preimage();
    error EscrowExpired();
    error EscrowNotYetExpired();
    error TransferFailed();
    error InsufficientGas();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    /// @notice Locks native ETH under a Credit-compatible `SHA-256` hashlock.
    function lockEth(
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external payable nonReentrant returns (bytes32 escrowId) {
        if (msg.value == 0) revert InvalidParameters();
        _checkLock(recipient, sha256Hashlock, expiry, xcrTargetHandleOrPocket);

        escrowId = _escrowId(recipient, address(0), msg.value, sha256Hashlock, expiry, salt);
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        _open(
            escrowId,
            recipient,
            address(0),
            msg.value,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Locks ERC-20 tokens (e.g. USDC / USDT / WBTC) under a Credit-compatible `SHA-256`
    ///         hashlock.
    function lockErc20(
        address token,
        uint256 amount,
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external nonReentrant returns (bytes32 escrowId) {
        if (
            token == address(0) ||
            token == address(this) ||
            token.code.length == 0 ||
            amount == 0
        ) {
            revert InvalidParameters();
        }
        _checkLock(recipient, sha256Hashlock, expiry, xcrTargetHandleOrPocket);

        escrowId = _escrowId(recipient, token, amount, sha256Hashlock, expiry, salt);
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        // The escrow is written only once the tokens are in, so nothing (not even a view call
        // from a token hook) ever sees an open escrow with nothing behind it. The lock above
        // keeps a hook from calling back into this contract meanwhile.
        uint256 balBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = _balanceOf(token, address(this));
        // Exactly `amount` must arrive: less is a fee on transfer, more a bonus or a rebase, and
        // either would make the escrow id (which hashes `amount`) differ from what is held.
        if (balAfter < balBefore || balAfter - balBefore != amount) revert InvalidParameters();

        _open(
            escrowId,
            recipient,
            token,
            amount,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Claims locked ETH or ERC-20 by revealing the 32-byte `SHA-256` preimage before
    ///         `expiry`. Anyone may submit the claim; the funds always go to `recipient`, so
    ///         copying a pending claim gains nothing.
    function claim(bytes32 escrowId, bytes32 preimage) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp >= e.expiry) revert EscrowExpired();
        if (sha256(abi.encodePacked(preimage)) != e.hashlock) revert InvalidSha256Preimage();

        e.status = STATUS_CLAIMED;
        emit Claimed(escrowId, preimage);
        _payOrCredit(escrowId, e.token, e.recipient, e.amount);
    }

    /// @notice Refunds 100% of locked ETH or ERC-20 back to `depositor` once
    ///         `block.timestamp >= expiry`. Anyone may submit the refund; the funds always go to
    ///         `depositor`.
    function refund(bytes32 escrowId) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp < e.expiry) revert EscrowNotYetExpired();

        e.status = STATUS_REFUNDED;
        emit Refunded(escrowId);
        _payOrCredit(escrowId, e.token, e.depositor, e.amount);
    }

    /// @notice Withdraws any fallback `claimableTokens[token][msg.sender]` balance to `msg.sender`.
    /// @param token Token contract address, or `address(0)` for native ETH.
    /// @return amount Exact amount withdrawn.
    function withdrawClaimable(address token) external nonReentrant returns (uint256 amount) {
        return _withdrawClaimable(token, msg.sender);
    }

    /// @notice Withdraws any fallback `claimableTokens[token][msg.sender]` balance to an
    ///         unblocked destination `to`.
    /// @param token Token contract address, or `address(0)` for native ETH.
    /// @param to Non-zero destination address (not this contract) to receive the funds.
    /// @return amount Exact amount withdrawn.
    function withdrawClaimable(
        address token,
        address to
    ) external nonReentrant returns (uint256 amount) {
        return _withdrawClaimable(token, to);
    }

    function _checkLock(
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string calldata xcrTargetHandleOrPocket
    ) private view {
        if (
            recipient == address(0) ||
            recipient == address(this) ||
            sha256Hashlock == bytes32(0) ||
            expiry < block.timestamp + MIN_SWAP_DURATION ||
            expiry > block.timestamp + MAX_SWAP_DURATION ||
            bytes(xcrTargetHandleOrPocket).length > MAX_TARGET_HANDLE_BYTES
        ) {
            revert InvalidParameters();
        }
    }

    function _escrowId(
        address recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt
    ) private view returns (bytes32) {
        // The depositor is part of the id, so nobody can take an id another depositor is about
        // to use by front-running their lock.
        return
            keccak256(
                abi.encode(
                    block.chainid,
                    address(this),
                    msg.sender,
                    recipient,
                    token,
                    amount,
                    sha256Hashlock,
                    expiry,
                    salt
                )
            );
    }

    function _open(
        bytes32 escrowId,
        address recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string calldata xcrTargetHandleOrPocket
    ) private {
        escrows[escrowId] = Escrow({
            depositor: msg.sender,
            recipient: recipient,
            token: token,
            amount: amount,
            hashlock: sha256Hashlock,
            expiry: expiry,
            status: STATUS_OPEN
        });
        emit Locked(
            escrowId,
            msg.sender,
            recipient,
            token,
            amount,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    function _withdrawClaimable(address token, address to) private returns (uint256 amount) {
        amount = claimableTokens[token][msg.sender];
        if (to == address(0) || to == address(this) || amount == 0) revert InvalidParameters();
        claimableTokens[token][msg.sender] = 0;
        emit ClaimableWithdrawn(token, msg.sender, to, amount);
        _pay(token, to, amount);
    }

    function _payOrCredit(
        bytes32 escrowId,
        address token,
        address beneficiary,
        uint256 value
    ) private {
        if (!_tryPay(token, beneficiary, value)) {
            claimableTokens[token][beneficiary] += value;
            emit ClaimableCredited(escrowId, token, beneficiary, value);
        }
    }

    function _tryPay(address token, address to, uint256 value) private returns (bool) {
        if (gasleft() < MIN_PUSH_GAS_LEFT) revert InsufficientGas();
        if (token == address(0)) {
            // `to` is strictly `e.recipient` (after SHA-256 preimage verification) or
            // `e.depositor` (after expiry), and `e.status` is already closed under `nonReentrant`.
            // slither-disable-next-line arbitrary-send-eth
            (bool ethOk, ) = to.call{gas: MAX_PUSH_GAS, value: value}("");
            return ethOk;
        }
        if (token.code.length == 0) return false;
        (bool beforeOk, uint256 balBefore) = _tryBalanceOf(token, address(this));
        if (!beforeOk) return false;
        if (gasleft() < MIN_PUSH_GAS_LEFT) revert InsufficientGas();

        bool ok = false;
        bool returnedTrueOrNothing = false;
        uint256 pushGas = MAX_PUSH_GAS;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0xa9059cbb))
            mstore(add(ptr, 4), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 36), value)
            mstore(0x00, 0)
            ok := call(pushGas, token, 0, ptr, 68, 0x00, 32)
            let rsize := returndatasize()
            returnedTrueOrNothing := or(iszero(rsize), and(eq(rsize, 32), eq(mload(0x00), 1)))
        }
        if (!ok) return false;
        (bool afterOk, uint256 balAfter) = _tryBalanceOf(token, address(this));
        if (!returnedTrueOrNothing) {
            if (!afterOk || balAfter != balBefore) revert TransferFailed();
            return false;
        }
        if (!afterOk || balBefore < balAfter || balBefore - balAfter != value) {
            revert TransferFailed();
        }
        return true;
    }

    function _pay(address token, address to, uint256 value) private {
        if (token == address(0)) {
            // `value` is strictly `claimableTokens[address(0)][msg.sender]`, zeroed before this
            // call under `nonReentrant`; `msg.sender` redirects only their own fallback balance.
            // slither-disable-next-line arbitrary-send-eth
            (bool ok, ) = to.call{value: value}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, to, value);
        }
    }

    function _tryBalanceOf(
        address token,
        address account
    ) private view returns (bool ok, uint256 bal) {
        ok = false;
        bal = 0;
        uint256 balGas = BALANCE_OF_GAS;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231))
            mstore(add(ptr, 4), and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(0x00, 0)
            let callOk := staticcall(balGas, token, ptr, 36, 0x00, 32)
            if and(callOk, iszero(lt(returndatasize(), 32))) {
                ok := 1
                bal := mload(0x00)
            }
        }
    }

    function _balanceOf(address token, address account) private view returns (uint256 bal) {
        bool ok = false;
        bal = 0;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x70a08231))
            mstore(add(ptr, 4), and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(0x00, 0)
            let callOk := staticcall(gas(), token, ptr, 36, 0x00, 32)
            if and(callOk, iszero(lt(returndatasize(), 32))) {
                ok := 1
                bal := mload(0x00)
            }
        }
        if (!ok) revert TransferFailed();
    }

    /// @dev `transfer` and `transferFrom` must not revert, and must return either nothing (USDT)
    ///      or a 32-byte `true`. Both copy at most 32 bytes of returndata into scratch space so
    ///      malicious ERC-20 tokens cannot trigger a return-data memory-expansion bomb during
    ///      `withdrawClaimable` or `lockErc20`. A token address with no code is refused at lock
    ///      time and here, since a call to an EOA would "succeed" with no return data.
    function _safeTransfer(address token, address to, uint256 value) private {
        if (token.code.length == 0) revert TransferFailed();
        bool ok = false;
        bool returnedTrueOrNothing = false;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0xa9059cbb))
            mstore(add(ptr, 4), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 36), value)
            mstore(0x00, 0)
            ok := call(gas(), token, 0, ptr, 68, 0x00, 32)
            let rsize := returndatasize()
            returnedTrueOrNothing := or(iszero(rsize), and(eq(rsize, 32), eq(mload(0x00), 1)))
        }
        if (!ok || !returnedTrueOrNothing) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) private {
        if (token.code.length == 0) revert TransferFailed();
        bool ok = false;
        bool returnedTrueOrNothing = false;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(224, 0x23b872dd))
            mstore(add(ptr, 4), and(from, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 36), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 68), value)
            mstore(0x00, 0)
            ok := call(gas(), token, 0, ptr, 100, 0x00, 32)
            let rsize := returndatasize()
            returnedTrueOrNothing := or(iszero(rsize), and(eq(rsize, 32), eq(mload(0x00), 1)))
        }
        if (!ok || !returnedTrueOrNothing) revert TransferFailed();
    }
}
