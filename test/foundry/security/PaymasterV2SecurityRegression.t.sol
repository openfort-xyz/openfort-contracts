// SPDX-License-Identifier: GPL-3.0
pragma solidity =0.8.19;

import {Test} from "lib/forge-std/src/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EntryPoint, UserOperation, IEntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {TestCounter} from "account-abstraction/test/TestCounter.sol";
import {MockERC20} from "contracts/mock/MockERC20.sol";
import {UpgradeableOpenfortAccount} from "contracts/core/upgradeable/UpgradeableOpenfortAccount.sol";
import {UpgradeableOpenfortFactory} from "contracts/core/upgradeable/UpgradeableOpenfortFactory.sol";
import {OpenfortPaymasterV2} from "contracts/paymaster/OpenfortPaymasterV2.sol";
import {OpenfortErrorsAndEvents} from "contracts/interfaces/OpenfortErrorsAndEvents.sol";

/**
 * @title PaymasterV2SecurityRegressionTest
 * @notice Regression tests for GHSA-26vq-w3xw-g75j:
 *  1) PostOpMode.postOpReverted must debit the depositor and never drain owner/other depositors' EntryPoint pool.
 *  2) Bundled UserOps must reserve maxOpCost in _validatePaymasterUserOp so a depositor cannot overspend.
 *  3) Owner deposit is tracked explicitly and cannot spend other depositors' balances.
 */
contract PaymasterV2SecurityRegressionTest is Test {
    using ECDSA for bytes32;

    EntryPoint internal entryPoint;
    OpenfortPaymasterV2 internal paymaster;
    UpgradeableOpenfortAccount internal accountImpl;
    UpgradeableOpenfortFactory internal factory;
    MockERC20 internal token;
    TestCounter internal counter;

    address internal paymasterOwner;
    uint256 internal paymasterOwnerKey;
    address internal accountOwner;
    uint256 internal accountOwnerKey;
    address internal depositorA;
    address internal depositorB;
    address payable internal beneficiary;
    address internal accountAddress;

    uint48 internal constant VALID_UNTIL = type(uint48).max;
    uint48 internal constant VALID_AFTER = 0;

    function setUp() public {
        (paymasterOwner, paymasterOwnerKey) = makeAddrAndKey("paymasterOwner");
        (accountOwner, accountOwnerKey) = makeAddrAndKey("accountOwner");
        depositorA = makeAddr("depositorA");
        depositorB = makeAddr("depositorB");
        beneficiary = payable(makeAddr("beneficiary"));

        vm.deal(paymasterOwner, 10 ether);
        vm.deal(depositorA, 10 ether);
        vm.deal(depositorB, 10 ether);

        entryPoint = new EntryPoint();
        vm.prank(paymasterOwner);
        paymaster = new OpenfortPaymasterV2(IEntryPoint(payable(address(entryPoint))), paymasterOwner);

        accountImpl = new UpgradeableOpenfortAccount();
        factory = new UpgradeableOpenfortFactory(
            paymasterOwner,
            address(entryPoint),
            address(accountImpl),
            2 days,
            1.5 days,
            0.5 days,
            5 days,
            makeAddr("guardian")
        );
        accountAddress = factory.createAccountWithNonce(accountOwner, "sec-1", true);

        token = new MockERC20();
        counter = new TestCounter();
    }

    function _buildSignedUserOp(
        uint256 nonce,
        bytes memory callData,
        OpenfortPaymasterV2.PolicyStrategy memory strategy,
        uint256 maxFeePerGas
    ) internal view returns (UserOperation memory op) {
        op = UserOperation({
            sender: accountAddress,
            nonce: nonce,
            initCode: bytes(""),
            callData: callData,
            callGasLimit: 200_000,
            verificationGasLimit: 200_000,
            preVerificationGas: 100_000,
            maxFeePerGas: maxFeePerGas,
            maxPriorityFeePerGas: maxFeePerGas,
            paymasterAndData: bytes(""),
            signature: bytes("")
        });

        bytes memory dataEncoded = abi.encode(VALID_UNTIL, VALID_AFTER, strategy);
        bytes32 pmHash = ECDSA.toEthSignedMessageHash(paymaster.getHash(op, VALID_UNTIL, VALID_AFTER, strategy));
        (uint8 pv, bytes32 pr, bytes32 ps) = vm.sign(paymasterOwnerKey, pmHash);
        op.paymasterAndData = abi.encodePacked(address(paymaster), dataEncoded, abi.encodePacked(pr, ps, pv));

        bytes32 opHash = ECDSA.toEthSignedMessageHash(entryPoint.getUserOpHash(op));
        (uint8 uv, bytes32 ur, bytes32 us) = vm.sign(accountOwnerKey, opHash);
        op.signature = abi.encodePacked(ur, us, uv);
    }

    function testPostOpRevertedDebitsDepositorAndPreventsPoolDrain() public {
        // Owner has a small deposit (0.05 ETH); Depositor A and Depositor B each deposit 1 ETH.
        vm.prank(paymasterOwner);
        paymaster.deposit{value: 0.05 ether}();
        vm.prank(depositorA);
        paymaster.depositFor{value: 1 ether}(depositorA);
        vm.prank(depositorB);
        paymaster.depositFor{value: 1 ether}(depositorB);

        // Give the account tokens but revoke approval inside callData so first _postOp reverts
        // and EntryPoint triggers _postOp(PostOpMode.postOpReverted, ...).
        token.mint(accountAddress, 1000 ether);
        vm.prank(accountOwner);
        UpgradeableOpenfortAccount(payable(accountAddress))
            .execute(
                address(token),
                0,
                abi.encodeWithSignature("approve(address,uint256)", address(paymaster), type(uint256).max)
            );

        OpenfortPaymasterV2.PolicyStrategy memory strategy = OpenfortPaymasterV2.PolicyStrategy({
            paymasterMode: OpenfortPaymasterV2.Mode.DynamicRate,
            depositor: depositorA,
            erc20Token: address(token),
            exchangeRate: 1_000
        });

        // Use high gas price (200 gwei) so 2 postOpReverted UserOps spend > 0.05 ETH (owner's entire deposit).
        uint256 gasPrice = 200 gwei;
        bytes memory revokeApprovalCall = abi.encodeWithSignature(
            "execute(address,uint256,bytes)",
            address(token),
            0,
            abi.encodeWithSignature("approve(address,uint256)", address(paymaster), 0)
        );

        uint256 epDepositBefore = entryPoint.balanceOf(address(paymaster));
        uint256 depositorABefore = paymaster.getDepositFor(depositorA);

        for (uint256 i = 0; i < 2; i++) {
            uint256 nonce = entryPoint.getNonce(accountAddress, 0);
            UserOperation[] memory ops = new UserOperation[](1);
            ops[0] = _buildSignedUserOp(nonce, revokeApprovalCall, strategy, gasPrice);
            entryPoint.handleOps(ops, beneficiary);
        }

        uint256 epSpent = epDepositBefore - entryPoint.balanceOf(address(paymaster));
        uint256 depositorASpent = depositorABefore - paymaster.getDepositFor(depositorA);

        // Confirm cumulative EntryPoint gas exceeded owner's 0.05 ETH deposit (the original underflow trigger).
        assertGt(epSpent, 0.05 ether, "Expected postOpReverted gas spent to exceed owner deposit");

        // Depositor A must have paid at least what EntryPoint deducted.
        assertGe(depositorASpent, epSpent, "Depositor A must be debited for postOpReverted gas");

        // Owner's deposit must NOT underflow and remains >= 0.05 ETH; owner can still withdraw.
        assertGe(paymaster.getDepositFor(paymasterOwner), 0.05 ether);
        vm.prank(paymasterOwner);
        paymaster.withdrawTo(payable(paymasterOwner), 0.05 ether);

        // Depositor B's 1 ETH deposit is completely untouched and fully withdrawable.
        assertEq(paymaster.getDepositFor(depositorB), 1 ether);
        uint256 depositorBEthBefore = depositorB.balance;
        vm.prank(depositorB);
        paymaster.withdrawDepositorTo(payable(depositorB), 1 ether);
        assertEq(depositorB.balance, depositorBEthBefore + 1 ether);
        assertEq(paymaster.getDepositFor(depositorB), 0);
    }

    function testBundledUserOpsCannotOverspendDepositor() public {
        vm.prank(paymasterOwner);
        paymaster.deposit{value: 1 ether}();
        // Depositor B puts 5 ETH in the shared EntryPoint pool.
        vm.prank(depositorB);
        paymaster.depositFor{value: 5 ether}(depositorB);

        // Single op prefund = (callGas 200k + 3*verifGas 200k + preVerifGas 100k) * 100 gwei = 900k * 100 gwei = 0.09 ETH.
        // maxOpCost = 0.09 ETH + (40k * 100 gwei) = 0.094 ETH.
        // Give Depositor A 0.12 ETH: enough for 1 op (0.094 ETH), NOT enough for 2 ops (0.188 ETH).
        vm.prank(depositorA);
        paymaster.depositFor{value: 0.12 ether}(depositorA);

        OpenfortPaymasterV2.PolicyStrategy memory strategy = OpenfortPaymasterV2.PolicyStrategy({
            paymasterMode: OpenfortPaymasterV2.Mode.PayForUser,
            depositor: depositorA,
            erc20Token: address(0),
            exchangeRate: 0
        });

        bytes memory countCall = abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(counter), 0, abi.encodeWithSignature("count()")
        );

        UserOperation[] memory ops = new UserOperation[](2);
        // Distinct 192-bit nonce keys allow two UserOps from the same sender in a single bundle.
        ops[0] = _buildSignedUserOp(entryPoint.getNonce(accountAddress, 0), countCall, strategy, 100 gwei);
        ops[1] = _buildSignedUserOp(entryPoint.getNonce(accountAddress, 1), countCall, strategy, 100 gwei);

        // Bundled 2nd UserOp must be rejected during validation because op[0] reserved its maxOpCost.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA33 reverted (or OOG)"));
        entryPoint.handleOps(ops, beneficiary);
        assertEq(counter.counters(accountAddress), 0);

        // After Depositor A tops up enough for both ops (>= 0.188 ETH), the 2-op bundle succeeds cleanly.
        vm.prank(depositorA);
        paymaster.depositFor{value: 0.08 ether}(depositorA);
        entryPoint.handleOps(ops, beneficiary);

        assertEq(counter.counters(accountAddress), 2);
        assertLt(paymaster.getDepositFor(depositorA), 0.2 ether);
        // Depositor B's balance is completely unaffected.
        assertEq(paymaster.getDepositFor(depositorB), 5 ether);
    }

    function testOwnerDepositTrackedExplicitlyAndCannotSpendOtherDepositors() public {
        // Owner only deposits 0.001 ETH, while Depositor B deposits 5 ETH into the shared EntryPoint balance.
        vm.prank(paymasterOwner);
        paymaster.deposit{value: 0.001 ether}();
        vm.prank(depositorB);
        paymaster.depositFor{value: 5 ether}(depositorB);

        OpenfortPaymasterV2.PolicyStrategy memory ownerStrategy = OpenfortPaymasterV2.PolicyStrategy({
            paymasterMode: OpenfortPaymasterV2.Mode.PayForUser,
            depositor: paymasterOwner,
            erc20Token: address(0),
            exchangeRate: 0
        });

        bytes memory countCall = abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(counter), 0, abi.encodeWithSignature("count()")
        );

        UserOperation[] memory ops = new UserOperation[](1);
        // maxOpCost = 0.094 ETH > owner's 0.001 ETH deposit (even though EntryPoint pool holds 5.001 ETH).
        ops[0] = _buildSignedUserOp(entryPoint.getNonce(accountAddress, 0), countCall, ownerStrategy, 100 gwei);

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA33 reverted (or OOG)"));
        entryPoint.handleOps(ops, beneficiary);
        assertEq(paymaster.getDepositFor(depositorB), 5 ether);
    }
}
