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

// Standalone Foundry stateful invariant suite for ../../CreditAtomicSwap.sol.
// Zero external Solidity imports or git submodules required.
// SPDX-License-Identifier: AGPL-3.0-only

pragma solidity 0.8.38;

import {CreditAtomicSwap} from "../../CreditAtomicSwap.sol";
import {ISwap, RejectEth, TestToken} from "../SwapTestTokens.sol";

/// @dev Minimal Foundry cheatcode interface (zero external dependencies).
interface VmInvariant {
    function warp(uint256 newTimestamp) external;
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
}

contract SwapInvariantHandler {
    VmInvariant private constant vm =
        VmInvariant(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint64 private constant MAX_WARP_TIMESTAMP = 33_355_766_400; // Year 3027

    struct OpenEscrow {
        bytes32 id;
        address token;
        address depositor;
        address recipient;
        uint256 amount;
        bytes32 preimage;
        uint64 expiry;
    }

    struct SettledEscrow {
        bytes32 id;
        bytes32 preimage;
    }

    CreditAtomicSwap public immutable swap;
    TestToken public immutable stdToken;
    TestToken public immutable usdtToken;
    RejectEth public immutable rejecter;

    address[] private _actors;
    OpenEscrow[] private _openEscrows;
    SettledEscrow[] private _settledEscrows;

    uint256 private _saltNonce;

    uint256 public ghostOpenEth;
    uint256 public ghostOpenStd;
    uint256 public ghostOpenUsdt;

    uint256 public ghostClaimableEth;
    uint256 public ghostClaimableStd;
    uint256 public ghostClaimableUsdt;

    uint256 public ghostDoubleSettlementSucceeded;

    error HandlerCheckFailed();

    constructor(CreditAtomicSwap swap_, TestToken stdToken_, TestToken usdtToken_) {
        swap = swap_;
        stdToken = stdToken_;
        usdtToken = usdtToken_;
        rejecter = new RejectEth(false);

        _actors.push(address(uint160(0x200001)));
        _actors.push(address(uint160(0x200002)));
        _actors.push(address(uint160(0x200003)));
        _actors.push(address(uint160(0x200004)));
        _actors.push(address(rejecter));
    }

    function lockEth(
        uint8 depositorIdx,
        uint8 recipientIdx,
        uint96 rawAmount,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 saltSeed
    ) external {
        address depositor = _actors[depositorIdx % _actors.length];
        address recipient = _actors[recipientIdx % _actors.length];
        uint256 amount = _bound(rawAmount, 1, 10 ether);
        uint64 duration = uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        uint64 expiry = uint64(block.timestamp) + duration;
        bytes32 hashlock = sha256(abi.encodePacked(preimage));
        bytes32 uniqueSalt = keccak256(abi.encode(saltSeed, ++_saltNonce));

        bytes32 id;
        if (depositor == address(rejecter)) {
            vm.deal(address(this), address(this).balance + amount);
            id = rejecter.lockEth{value: amount}(ISwap(address(swap)), recipient, hashlock, expiry, uniqueSalt);
        } else {
            vm.deal(depositor, depositor.balance + amount);
            vm.prank(depositor);
            id = swap.lockEth{value: amount}(recipient, hashlock, expiry, uniqueSalt, "");
        }

        _openEscrows.push(
            OpenEscrow({
                id: id,
                token: address(0),
                depositor: depositor,
                recipient: recipient,
                amount: amount,
                preimage: preimage,
                expiry: expiry
            })
        );
        ghostOpenEth += amount;
    }

    function lockErc20(
        uint8 tokenIdx,
        uint8 depositorIdx,
        uint8 recipientIdx,
        uint96 rawAmount,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 saltSeed
    ) external {
        TestToken tok = (tokenIdx % 2 == 0) ? stdToken : usdtToken;
        // Pick an EOA depositor (indices 0..3) so mint+approve+lock stays straightforward.
        address depositor = _actors[depositorIdx % 4];
        address recipient = _actors[recipientIdx % _actors.length];
        uint256 amount = _bound(rawAmount, 1, 1e18);
        uint64 duration = uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        uint64 expiry = uint64(block.timestamp) + duration;
        bytes32 hashlock = sha256(abi.encodePacked(preimage));
        bytes32 uniqueSalt = keccak256(abi.encode(saltSeed, ++_saltNonce));

        tok.mint(depositor, amount);
        vm.prank(depositor);
        tok.approve(address(swap), amount);

        vm.prank(depositor);
        try swap.lockErc20(address(tok), amount, recipient, hashlock, expiry, uniqueSalt, "") returns (bytes32 id) {
            _openEscrows.push(
                OpenEscrow({
                    id: id,
                    token: address(tok),
                    depositor: depositor,
                    recipient: recipient,
                    amount: amount,
                    preimage: preimage,
                    expiry: expiry
                })
            );
            if (address(tok) == address(stdToken)) {
                ghostOpenStd += amount;
            } else {
                ghostOpenUsdt += amount;
            }
        } catch {
            // Reverted lock (e.g. blocked depositor) must leave swap balance & ghost accounting unchanged.
        }
    }

    function warpForward(uint32 rawDelta) external {
        uint256 delta = _bound(rawDelta, 1, 7 days);
        uint256 nextTs = block.timestamp + delta;
        if (nextTs <= MAX_WARP_TIMESTAMP) {
            vm.warp(nextTs);
        }
    }

    function toggleTokenBlock(uint8 tokenIdx, uint8 actorIdx, uint8 mode) external {
        TestToken tok = (tokenIdx % 2 == 0) ? stdToken : usdtToken;
        address actor = _actors[actorIdx % _actors.length];
        uint8 m = mode % 5;

        tok.setBlockedRevert(actor, m == 1);
        tok.setBlockedFalse(actor, m == 2);
        tok.setBombTransferWords(actor, m == 3 ? 64 : 0);
        tok.setBombRevertWords(actor, m == 4 ? 64 : 0);
    }

    function claim(uint256 escrowSeed, uint8 callerIdx) external {
        uint256 len = _openEscrows.length;
        if (len == 0) return;
        uint256 idx = escrowSeed % len;
        OpenEscrow memory e = _openEscrows[idx];
        address caller = _actors[callerIdx % 4];

        if (block.timestamp >= e.expiry) {
            vm.prank(caller);
            try swap.claim(e.id, e.preimage) {
                ghostDoubleSettlementSucceeded += 1;
            } catch {}
            return;
        }

        uint256 claimableBefore = swap.claimableTokens(e.token, e.recipient);
        vm.prank(caller);
        swap.claim(e.id, e.preimage);
        uint256 claimableAfter = swap.claimableTokens(e.token, e.recipient);

        _removeOpen(idx);
        _settledEscrows.push(SettledEscrow({id: e.id, preimage: e.preimage}));
        _decOpen(e.token, e.amount);
        if (claimableAfter > claimableBefore) {
            _incClaimable(e.token, claimableAfter - claimableBefore);
        }
    }

    function refund(uint256 escrowSeed, uint8 callerIdx) external {
        uint256 len = _openEscrows.length;
        if (len == 0) return;
        uint256 idx = escrowSeed % len;
        OpenEscrow memory e = _openEscrows[idx];
        address caller = _actors[callerIdx % 4];

        if (block.timestamp < e.expiry) {
            vm.prank(caller);
            try swap.refund(e.id) {
                ghostDoubleSettlementSucceeded += 1;
            } catch {}
            return;
        }

        uint256 claimableBefore = swap.claimableTokens(e.token, e.depositor);
        vm.prank(caller);
        swap.refund(e.id);
        uint256 claimableAfter = swap.claimableTokens(e.token, e.depositor);

        _removeOpen(idx);
        _settledEscrows.push(SettledEscrow({id: e.id, preimage: e.preimage}));
        _decOpen(e.token, e.amount);
        if (claimableAfter > claimableBefore) {
            _incClaimable(e.token, claimableAfter - claimableBefore);
        }
    }

    function withdrawClaimable(uint8 tokenIdx, uint8 actorIdx, uint8 destIdx, bool selfPull) external {
        address asset = _asset(tokenIdx);
        address actor = _actors[actorIdx % _actors.length];
        uint256 bal = swap.claimableTokens(asset, actor);
        if (bal == 0) return;

        address dest = _actors[destIdx % 4]; // EOA destination (indices 0..3)

        if (actor == address(rejecter) && asset == address(0)) {
            try rejecter.pullEth(address(swap), dest) returns (uint256 pulled) {
                if (pulled != bal) revert HandlerCheckFailed();
                _decClaimable(asset, pulled);
            } catch {}
            return;
        }

        vm.prank(actor);
        if (selfPull) {
            try swap.withdrawClaimable(asset) returns (uint256 pulled) {
                if (pulled != bal) revert HandlerCheckFailed();
                _decClaimable(asset, pulled);
            } catch {}
        } else {
            try swap.withdrawClaimable(asset, dest) returns (uint256 pulled) {
                if (pulled != bal) revert HandlerCheckFailed();
                _decClaimable(asset, pulled);
            } catch {}
        }
    }

    function tryReplaySettled(uint256 settledSeed) external {
        uint256 len = _settledEscrows.length;
        if (len == 0) return;
        SettledEscrow memory s = _settledEscrows[settledSeed % len];

        try swap.claim(s.id, s.preimage) {
            ghostDoubleSettlementSucceeded += 1;
        } catch {}

        try swap.refund(s.id) {
            ghostDoubleSettlementSucceeded += 1;
        } catch {}
    }

    function actorCount() external view returns (uint256) {
        return _actors.length;
    }

    function actorAt(uint256 idx) external view returns (address) {
        return _actors[idx];
    }

    function openEscrowCount() external view returns (uint256) {
        return _openEscrows.length;
    }

    function openEscrowIdAt(uint256 idx) external view returns (bytes32) {
        return _openEscrows[idx].id;
    }

    function settledEscrowCount() external view returns (uint256) {
        return _settledEscrows.length;
    }

    function settledEscrowIdAt(uint256 idx) external view returns (bytes32) {
        return _settledEscrows[idx].id;
    }

    function _asset(uint8 idx) private view returns (address) {
        uint8 m = idx % 3;
        if (m == 0) return address(0);
        if (m == 1) return address(stdToken);
        return address(usdtToken);
    }

    function _removeOpen(uint256 idx) private {
        uint256 last = _openEscrows.length - 1;
        if (idx != last) {
            _openEscrows[idx] = _openEscrows[last];
        }
        _openEscrows.pop();
    }

    function _decOpen(address asset, uint256 amount) private {
        if (asset == address(0)) {
            ghostOpenEth -= amount;
        } else if (asset == address(stdToken)) {
            ghostOpenStd -= amount;
        } else {
            ghostOpenUsdt -= amount;
        }
    }

    function _incClaimable(address asset, uint256 amount) private {
        if (asset == address(0)) {
            ghostClaimableEth += amount;
        } else if (asset == address(stdToken)) {
            ghostClaimableStd += amount;
        } else {
            ghostClaimableUsdt += amount;
        }
    }

    function _decClaimable(address asset, uint256 amount) private {
        if (asset == address(0)) {
            ghostClaimableEth -= amount;
        } else if (asset == address(stdToken)) {
            ghostClaimableStd -= amount;
        } else {
            ghostClaimableUsdt -= amount;
        }
    }

    function _bound(uint256 x, uint256 minVal, uint256 maxVal) private pure returns (uint256) {
        if (minVal == maxVal) return minVal;
        return minVal + (x % (maxVal - minVal + 1));
    }
}

contract CreditAtomicSwapInvariantTest {
    VmInvariant private constant vm =
        VmInvariant(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint64 private constant START_TIME = 1_800_000_000;
    uint8 private constant STATUS_OPEN = 1;
    uint8 private constant STATUS_CLAIMED = 2;
    uint8 private constant STATUS_REFUNDED = 3;

    CreditAtomicSwap private swap;
    TestToken private stdToken;
    TestToken private usdtToken;
    SwapInvariantHandler private handler;
    address[] private _targetedContracts;

    function setUp() public {
        vm.warp(START_TIME);
        swap = new CreditAtomicSwap();
        stdToken = _deployToken(0);
        usdtToken = _deployToken(1);
        handler = new SwapInvariantHandler(swap, stdToken, usdtToken);
        _targetedContracts.push(address(handler));
    }

    function _deployToken(uint8 mode) private returns (TestToken) {
        return new TestToken(mode);
    }

    /// @notice Instructs Foundry's invariant runner to fuzz only `SwapInvariantHandler`.
    function targetContracts() public view returns (address[] memory) {
        return _targetedContracts;
    }

    error InvariantViolation(uint8 code);

    /// @notice Exact conservation of ETH and ERC-20 (standard + USDT) balances:
    ///         balance(swap) == sum(open escrows) + sum(claimableTokens).
    function invariant_solvencyConservation() public view {
        uint256 openEth = 0;
        uint256 openStd = 0;
        uint256 openUsdt = 0;

        uint256 openLen = handler.openEscrowCount();
        for (uint256 i = 0; i < openLen; ++i) {
            bytes32 id = handler.openEscrowIdAt(i);
            (, , address tok, , uint8 status, uint256 amt, ) = swap.escrows(id);
            if (status != STATUS_OPEN) revert InvariantViolation(1);
            if (tok == address(0)) {
                openEth += amt;
            } else if (tok == address(stdToken)) {
                openStd += amt;
            } else {
                if (tok != address(usdtToken)) revert InvariantViolation(2);
                openUsdt += amt;
            }
        }

        if (openEth != handler.ghostOpenEth()) revert InvariantViolation(3);
        if (openStd != handler.ghostOpenStd()) revert InvariantViolation(4);
        if (openUsdt != handler.ghostOpenUsdt()) revert InvariantViolation(5);

        uint256 claimableEth = 0;
        uint256 claimableStd = 0;
        uint256 claimableUsdt = 0;

        uint256 actorLen = handler.actorCount();
        for (uint256 i = 0; i < actorLen; ++i) {
            address actor = handler.actorAt(i);
            claimableEth += swap.claimableTokens(address(0), actor);
            claimableStd += swap.claimableTokens(address(stdToken), actor);
            claimableUsdt += swap.claimableTokens(address(usdtToken), actor);
        }

        if (claimableEth != handler.ghostClaimableEth()) revert InvariantViolation(6);
        if (claimableStd != handler.ghostClaimableStd()) revert InvariantViolation(7);
        if (claimableUsdt != handler.ghostClaimableUsdt()) revert InvariantViolation(8);

        if (address(swap).balance != openEth + claimableEth) revert InvariantViolation(9);
        if (stdToken.balanceOf(address(swap)) != openStd + claimableStd) revert InvariantViolation(10);
        if (usdtToken.balanceOf(address(swap)) != openUsdt + claimableUsdt) revert InvariantViolation(11);
    }

    /// @notice Once an escrow is claimed or refunded, it remains permanently settled and can
    ///         never be claimed or refunded a second time.
    function invariant_noDoubleSettlement() public view {
        if (handler.ghostDoubleSettlementSucceeded() != 0) revert InvariantViolation(12);
        uint256 settledLen = handler.settledEscrowCount();
        for (uint256 i = 0; i < settledLen; ++i) {
            bytes32 id = handler.settledEscrowIdAt(i);
            (, , , , uint8 status, , ) = swap.escrows(id);
            if (status != STATUS_CLAIMED && status != STATUS_REFUNDED) revert InvariantViolation(13);
        }
    }
}
