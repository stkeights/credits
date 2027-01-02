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

// Standalone Foundry fuzz and regression suite for ../../CreditAtomicSwap.sol.
// Zero external Solidity imports or git submodules required.
// SPDX-License-Identifier: AGPL-3.0-only

pragma solidity 0.8.38;

import {CreditAtomicSwap} from "../../CreditAtomicSwap.sol";
import {TestToken} from "../SwapTestTokens.sol";

/// @dev Minimal Foundry cheatcode interface (zero external dependencies).
interface Vm {
    function warp(uint256 newTimestamp) external;
    function chainId(uint256 newChainId) external;
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertData) external;
}

abstract contract SwapTestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint64 internal constant START_TIME = 1_800_000_000;
    uint64 internal constant YEAR_2106_TS = 4_300_000_000; // > 2^32
    uint64 internal constant YEAR_3027_TS = 33_355_766_400;

    uint8 internal constant STATUS_OPEN = 1;
    uint8 internal constant STATUS_CLAIMED = 2;
    uint8 internal constant STATUS_REFUNDED = 3;

    error AssertionFailed();

    CreditAtomicSwap internal swap;
    TestToken internal stdToken;
    TestToken internal usdtToken;

    function setUp() public virtual {
        vm.chainId(1);
        vm.warp(START_TIME);
        swap = _deploySwap();
        stdToken = _deployToken(0);
        usdtToken = _deployToken(1);
    }

    function _deploySwap() internal returns (CreditAtomicSwap) {
        return new CreditAtomicSwap();
    }

    function _deployToken(uint8 mode) internal returns (TestToken) {
        return new TestToken(mode);
    }

    function _actor(uint16 seed) internal pure returns (address) {
        return address(uint160(0x100000 + uint256(seed)));
    }

    function _bound(uint256 x, uint256 minVal, uint256 maxVal) internal pure returns (uint256) {
        if (minVal == maxVal) return minVal;
        return minVal + (x % (maxVal - minVal + 1));
    }

    function _assertEq(uint256 a, uint256 b) internal pure {
        if (a != b) revert AssertionFailed();
    }

    function _assertEq(address a, address b) internal pure {
        if (a != b) revert AssertionFailed();
    }

    function _assertEq(bytes32 a, bytes32 b) internal pure {
        if (a != b) revert AssertionFailed();
    }

    function _assertNeq(bytes32 a, bytes32 b) internal pure {
        if (a == b) revert AssertionFailed();
    }
}

contract CreditAtomicSwapTest is SwapTestBase {

    function testFuzz_lockEthClaimAndRefund(
        uint96 rawAmount,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 salt,
        uint16 depositorSeed
    ) public {
        uint256 amount = _bound(rawAmount, 1, 100 ether);
        uint64 expiry =
            uint64(block.timestamp) + uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        address depositor = _actor(depositorSeed);
        address recipient = _actor(uint16(depositorSeed + 1));
        bytes32 hashlock = sha256(abi.encodePacked(preimage));

        // Path 1: lock -> wrong preimage fails -> early refund fails -> claim succeeds -> replay fails
        vm.deal(depositor, amount * 2);
        vm.prank(depositor);
        bytes32 idClaim = swap.lockEth{value: amount}(recipient, hashlock, expiry, salt, "alice.xcr");

        {
            (
                address storedDepositor,
                address storedRecipient,
                address storedToken,
                uint64 storedExpiry,
                uint8 storedStatus,
                uint256 storedAmount,
                bytes32 storedHashlock
            ) = swap.escrows(idClaim);
            _assertEq(storedDepositor, depositor);
            _assertEq(storedRecipient, recipient);
            _assertEq(storedToken, address(0));
            _assertEq(storedExpiry, expiry);
            _assertEq(storedStatus, STATUS_OPEN);
            _assertEq(storedAmount, amount);
            _assertEq(storedHashlock, hashlock);
        }

        vm.expectRevert(CreditAtomicSwap.InvalidSha256Preimage.selector);
        swap.claim(idClaim, bytes32(uint256(preimage) ^ 1));

        vm.warp(uint256(expiry) - 1);
        vm.expectRevert(CreditAtomicSwap.EscrowNotYetExpired.selector);
        swap.refund(idClaim);

        {
            uint256 recipientBefore = recipient.balance;
            swap.claim(idClaim, preimage);
            _assertEq(recipient.balance - recipientBefore, amount);
            (, , , , uint8 claimedStatus, , ) = swap.escrows(idClaim);
            _assertEq(claimedStatus, STATUS_CLAIMED);
        }

        vm.expectRevert(CreditAtomicSwap.EscrowNotOpen.selector);
        swap.claim(idClaim, preimage);
        vm.warp(expiry);
        vm.expectRevert(CreditAtomicSwap.EscrowNotOpen.selector);
        swap.refund(idClaim);

        // Path 2: lock -> claim at expiry fails -> refund at expiry succeeds -> replay fails
        vm.warp(START_TIME);
        vm.prank(depositor);
        bytes32 idRefund = swap.lockEth{value: amount}(recipient, hashlock, expiry, bytes32(uint256(salt) ^ 1), "");
        _assertNeq(idRefund, idClaim);

        vm.warp(expiry);
        vm.expectRevert(CreditAtomicSwap.EscrowExpired.selector);
        swap.claim(idRefund, preimage);

        {
            uint256 depositorBefore = depositor.balance;
            swap.refund(idRefund);
            _assertEq(depositor.balance - depositorBefore, amount);
            (, , , , uint8 refundedStatus, , ) = swap.escrows(idRefund);
            _assertEq(refundedStatus, STATUS_REFUNDED);
        }

        vm.expectRevert(CreditAtomicSwap.EscrowNotOpen.selector);
        swap.refund(idRefund);
        _assertEq(address(swap).balance, 0);
    }

    function testFuzz_lockErc20StandardAndUsdt(
        bool isUsdt,
        uint96 rawAmount,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 salt,
        uint16 depositorSeed
    ) public {
        TestToken tok = isUsdt ? usdtToken : stdToken;
        uint256 amount = _bound(rawAmount, 1, 1e24);
        uint64 expiry =
            uint64(block.timestamp) + uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        address depositor = _actor(depositorSeed);
        address recipient = _actor(uint16(depositorSeed + 1));
        bytes32 hashlock = sha256(abi.encodePacked(preimage));

        tok.mint(depositor, amount * 2);
        vm.prank(depositor);
        tok.approve(address(swap), amount * 2);

        // Claim leg
        {
            vm.prank(depositor);
            bytes32 idClaim = swap.lockErc20(address(tok), amount, recipient, hashlock, expiry, salt, "bob.xcr");
            _assertEq(tok.balanceOf(address(swap)), amount);

            uint256 recipientBefore = tok.balanceOf(recipient);
            swap.claim(idClaim, preimage);
            _assertEq(tok.balanceOf(recipient) - recipientBefore, amount);
            _assertEq(tok.balanceOf(address(swap)), 0);
        }

        // Refund leg
        {
            vm.prank(depositor);
            bytes32 idRefund =
                swap.lockErc20(address(tok), amount, recipient, hashlock, expiry, bytes32(uint256(salt) ^ 1), "");
            _assertEq(tok.balanceOf(address(swap)), amount);

            vm.warp(expiry);
            uint256 depositorBefore = tok.balanceOf(depositor);
            swap.refund(idRefund);
            _assertEq(tok.balanceOf(depositor) - depositorBefore, amount);
            _assertEq(tok.balanceOf(address(swap)), 0);
        }
    }

    struct CrossChainArgs {
        uint256 chainA;
        uint256 chainB;
        uint256 amount;
        bytes32 hashlock;
        uint64 expiry;
        bytes32 salt;
    }

    function testFuzz_crossChainEscrowIdSeparation(
        uint64 rawChainA,
        uint64 rawChainB,
        uint96 rawAmount,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 salt
    ) public {
        CrossChainArgs memory a;
        a.chainA = _bound(rawChainA, 1, type(uint64).max - 1);
        a.chainB = _bound(rawChainB, 1, type(uint64).max - 1);
        if (a.chainB == a.chainA) a.chainB = a.chainA + 1;
        a.amount = _bound(rawAmount, 1, 10 ether);
        a.expiry =
            uint64(block.timestamp) + uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        a.hashlock = sha256(abi.encodePacked(preimage));
        a.salt = salt;

        // Same swap contract address, same parameters, different block.chainid -> distinct escrowId
        vm.deal(_actor(1), a.amount * 2);

        vm.chainId(a.chainA);
        vm.prank(_actor(1));
        bytes32 idEthA = swap.lockEth{value: a.amount}(_actor(2), a.hashlock, a.expiry, a.salt, "xchain.xcr");
        _assertEq(idEthA, _expectedId(a.chainA, address(0), a));

        vm.chainId(a.chainB);
        vm.prank(_actor(1));
        bytes32 idEthB = swap.lockEth{value: a.amount}(_actor(2), a.hashlock, a.expiry, a.salt, "xchain.xcr");
        _assertEq(idEthB, _expectedId(a.chainB, address(0), a));
        _assertNeq(idEthA, idEthB);

        // Same for ERC-20 locks across chains
        stdToken.mint(_actor(1), a.amount * 2);
        vm.prank(_actor(1));
        stdToken.approve(address(swap), a.amount * 2);

        vm.chainId(a.chainA);
        vm.prank(_actor(1));
        bytes32 idTokA = swap.lockErc20(address(stdToken), a.amount, _actor(2), a.hashlock, a.expiry, a.salt, "");
        _assertEq(idTokA, _expectedId(a.chainA, address(stdToken), a));

        vm.chainId(a.chainB);
        vm.prank(_actor(1));
        bytes32 idTokB = swap.lockErc20(address(stdToken), a.amount, _actor(2), a.hashlock, a.expiry, a.salt, "");
        _assertEq(idTokB, _expectedId(a.chainB, address(stdToken), a));
        _assertNeq(idTokA, idTokB);
    }

    function test_crossChainMainnetArbitrumBaseSeparation() public {
        address depositor = _actor(11);
        address recipient = _actor(12);
        bytes32 preimage = keccak256("xcr-cross-chain-preimage");
        bytes32 hashlock = sha256(abi.encodePacked(preimage));
        uint64 expiry = START_TIME + 2 hours;
        bytes32 salt = keccak256("xcr-cross-chain-salt");
        uint256 amount = 1 ether;

        // Simulate three independent chains (Ethereum 1, Arbitrum 42161, Base 8453) with separate storage
        vm.chainId(1);
        CreditAtomicSwap swapEth = _deploySwap();
        vm.chainId(42161);
        CreditAtomicSwap swapArb = _deploySwap();
        vm.chainId(8453);
        CreditAtomicSwap swapBase = _deploySwap();

        vm.deal(depositor, amount * 3);

        vm.chainId(1);
        vm.prank(depositor);
        bytes32 idEth = swapEth.lockEth{value: amount}(recipient, hashlock, expiry, salt, "");

        vm.chainId(42161);
        vm.prank(depositor);
        bytes32 idArb = swapArb.lockEth{value: amount}(recipient, hashlock, expiry, salt, "");

        vm.chainId(8453);
        vm.prank(depositor);
        bytes32 idBase = swapBase.lockEth{value: amount}(recipient, hashlock, expiry, salt, "");

        _assertNeq(idEth, idArb);
        _assertNeq(idEth, idBase);
        _assertNeq(idArb, idBase);

        // Cross-chain replay of Ethereum's escrowId on Arbitrum or Base reverts EscrowNotOpen
        vm.chainId(42161);
        vm.expectRevert(CreditAtomicSwap.EscrowNotOpen.selector);
        swapArb.claim(idEth, preimage);

        vm.chainId(8453);
        vm.expectRevert(CreditAtomicSwap.EscrowNotOpen.selector);
        swapBase.claim(idEth, preimage);

        // Claiming on Ethereum succeeds without touching Arbitrum or Base
        vm.chainId(1);
        swapEth.claim(idEth, preimage);
        (, , , , uint8 statusArb, , ) = swapArb.escrows(idArb);
        (, , , , uint8 statusBase, , ) = swapBase.escrows(idBase);
        _assertEq(statusArb, STATUS_OPEN);
        _assertEq(statusBase, STATUS_OPEN);
    }

    function _expectedId(uint256 chainId_, address token, CrossChainArgs memory a) private view returns (bytes32) {
        return keccak256(
            abi.encode(chainId_, address(swap), _actor(1), _actor(2), token, a.amount, a.hashlock, a.expiry, a.salt)
        );
    }
}

contract CreditAtomicSwapSecurityTest is SwapTestBase {
    function testFuzz_uint64ExpiriesYear2106And3027(
        bool use3027,
        uint32 extraSeconds,
        uint64 rawDuration,
        bytes32 preimage,
        bytes32 salt
    ) public {
        uint64 nowTs = (use3027 ? YEAR_3027_TS : YEAR_2106_TS) + uint64(extraSeconds);
        uint64 expiry = nowTs + uint64(_bound(rawDuration, swap.MIN_SWAP_DURATION(), swap.MAX_SWAP_DURATION()));
        bytes32 hashlock = sha256(abi.encodePacked(preimage));

        vm.warp(nowTs);
        vm.deal(_actor(21), 2 ether);

        // ETH claim leg at far-future uint64 timestamp
        {
            vm.prank(_actor(21));
            bytes32 idClaim = swap.lockEth{value: 1 ether}(_actor(22), hashlock, expiry, salt, "");
            (, , , uint64 storedExpiry, , , ) = swap.escrows(idClaim);
            _assertEq(storedExpiry, expiry);

            vm.warp(uint256(expiry) - 1);
            vm.expectRevert(CreditAtomicSwap.EscrowNotYetExpired.selector);
            swap.refund(idClaim);
            swap.claim(idClaim, preimage);
        }

        // ETH refund leg at far-future uint64 timestamp
        {
            vm.warp(nowTs);
            vm.prank(_actor(21));
            bytes32 idRefund =
                swap.lockEth{value: 1 ether}(_actor(22), hashlock, expiry, bytes32(uint256(salt) ^ 1), "");
            vm.warp(expiry);
            vm.expectRevert(CreditAtomicSwap.EscrowExpired.selector);
            swap.claim(idRefund, preimage);
            swap.refund(idRefund);
        }
    }

    function testFuzz_withdrawClaimableReturnAndRevertBombs(
        uint16 rawWords,
        bool revertBomb,
        bool isUsdt,
        uint96 rawAmount,
        bytes32 preimage,
        bytes32 salt
    ) public {
        TestToken tok = isUsdt ? usdtToken : stdToken;
        uint256 amount = _bound(rawAmount, 1, 1e20);
        address recipient = _actor(32);

        // Lock & settle into claimableTokens via blacklist
        {
            address depositor = _actor(31);
            bytes32 hashlock = sha256(abi.encodePacked(preimage));
            uint64 expiry = uint64(block.timestamp) + 2 hours;

            tok.mint(depositor, amount);
            vm.prank(depositor);
            tok.approve(address(swap), amount);
            vm.prank(depositor);
            bytes32 id = swap.lockErc20(address(tok), amount, recipient, hashlock, expiry, salt, "");

            tok.setBlockedRevert(recipient, true);
            swap.claim(id, preimage);
            _assertEq(swap.claimableTokens(address(tok), recipient), amount);
        }

        // Arm a return-data or revert-data bomb on bombDest and verify bounded-memory clean revert
        {
            address bombDest = _actor(33);
            uint256 words = _bound(rawWords, 2, 6000);
            if (revertBomb) {
                tok.setBombRevertWords(bombDest, words);
            } else {
                tok.setBombTransferWords(bombDest, words);
            }
            vm.prank(recipient);
            vm.expectRevert(CreditAtomicSwap.TransferFailed.selector);
            swap.withdrawClaimable{gas: 500_000}(address(tok), bombDest);
            _assertEq(swap.claimableTokens(address(tok), recipient), amount);
        }

        // Non-canonical bool word (2) must also fail cleanly, then unblocked pull (incl. USDT) pays 100%
        {
            address safeDest = _actor(34);
            tok.setBadReturnWord(safeDest, 2);
            vm.prank(recipient);
            vm.expectRevert(CreditAtomicSwap.TransferFailed.selector);
            swap.withdrawClaimable(address(tok), safeDest);
            tok.setBadReturnWord(safeDest, 0);

            uint256 safeBefore = tok.balanceOf(safeDest);
            vm.prank(recipient);
            uint256 withdrawn = swap.withdrawClaimable(address(tok), safeDest);
            _assertEq(withdrawn, amount);
            _assertEq(tok.balanceOf(safeDest) - safeBefore, amount);
            _assertEq(swap.claimableTokens(address(tok), recipient), 0);
        }
    }

    function testFuzz_lockParameterBoundsRejected(uint64 rawOffset, bytes32 preimage, bytes32 salt) public {
        address depositor = _actor(41);
        address recipient = _actor(42);
        bytes32 hashlock = sha256(abi.encodePacked(preimage));
        vm.deal(depositor, 10 ether);

        // Too short: < MIN_SWAP_DURATION
        uint64 tooShort = uint64(block.timestamp) + uint64(_bound(rawOffset, 0, swap.MIN_SWAP_DURATION() - 1));
        vm.prank(depositor);
        vm.expectRevert(CreditAtomicSwap.InvalidParameters.selector);
        swap.lockEth{value: 1 ether}(recipient, hashlock, tooShort, salt, "");

        // Too long: > MAX_SWAP_DURATION
        uint64 tooLong = uint64(block.timestamp) + swap.MAX_SWAP_DURATION() + 1 + uint64(_bound(rawOffset, 0, 365 days));
        vm.prank(depositor);
        vm.expectRevert(CreditAtomicSwap.InvalidParameters.selector);
        swap.lockEth{value: 1 ether}(recipient, hashlock, tooLong, salt, "");

        // Self-recipient and zero-recipient rejected
        uint64 validExpiry = uint64(block.timestamp) + swap.MIN_SWAP_DURATION();
        vm.prank(depositor);
        vm.expectRevert(CreditAtomicSwap.InvalidParameters.selector);
        swap.lockEth{value: 1 ether}(address(swap), hashlock, validExpiry, salt, "");

        vm.prank(depositor);
        vm.expectRevert(CreditAtomicSwap.InvalidParameters.selector);
        swap.lockEth{value: 1 ether}(address(0), hashlock, validExpiry, salt, "");

        // Zero hashlock rejected
        vm.prank(depositor);
        vm.expectRevert(CreditAtomicSwap.InvalidParameters.selector);
        swap.lockEth{value: 1 ether}(recipient, bytes32(0), validExpiry, salt, "");
    }
}
