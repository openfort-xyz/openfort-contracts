// SPDX-License-Identifier: GPL-3.0
pragma solidity =0.8.19;

import {Test} from "lib/forge-std/src/Test.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {EntryPoint, UserOperation, IEntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {TestCounter} from "account-abstraction/test/TestCounter.sol";
import {UpgradeableOpenfortAccount} from "contracts/core/upgradeable/UpgradeableOpenfortAccount.sol";
import {UpgradeableOpenfortFactory} from "contracts/core/upgradeable/UpgradeableOpenfortFactory.sol";

/**
 * @title SessionKeyV6SecurityRegressionTest
 * @notice Regression tests for GHSA-x6qf-pxr4-rmcm on EntryPoint v0.6 BaseOpenfortAccount:
 *  1) Whitelisted or use-limited session keys must be rejected by ERC-1271 isValidSignature.
 *  2) Unrestricted master session keys within validity window remain accepted by isValidSignature.
 *  3) Revoking and re-registering a session key must invalidate its previous whitelist entries.
 */
contract SessionKeyV6SecurityRegressionTest is Test {
    using ECDSA for bytes32;

    bytes4 internal constant MAGICVALUE = 0x1626ba7e;
    bytes4 internal constant INVALID_SIG = 0xffffffff;
    bytes32 internal constant OF_MSG_TYPEHASH = 0x57159f03b9efda178eab2037b2ec0b51ce11be0051b8a2a9992c29dc260e4a30;
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    EntryPoint internal entryPoint;
    UpgradeableOpenfortAccount internal accountImpl;
    UpgradeableOpenfortFactory internal factory;
    UpgradeableOpenfortAccount internal account;
    TestCounter internal oldGame;
    TestCounter internal newGame;

    address internal ownerAddr;
    uint256 internal ownerKey;
    address internal sessionKey;
    uint256 internal sessionKeyPriv;
    address payable internal beneficiary;

    function setUp() public {
        (ownerAddr, ownerKey) = makeAddrAndKey("owner");
        (sessionKey, sessionKeyPriv) = makeAddrAndKey("sessionKey");
        beneficiary = payable(makeAddr("beneficiary"));

        entryPoint = new EntryPoint();
        accountImpl = new UpgradeableOpenfortAccount();
        factory = new UpgradeableOpenfortFactory(
            ownerAddr,
            address(entryPoint),
            address(accountImpl),
            2 days,
            1.5 days,
            0.5 days,
            5 days,
            makeAddr("guardian")
        );

        address accountAddr = factory.createAccountWithNonce(ownerAddr, "sk-v6-1", true);
        account = UpgradeableOpenfortAccount(payable(accountAddr));
        vm.deal(accountAddr, 5 ether);

        oldGame = new TestCounter();
        newGame = new TestCounter();
    }

    function _signERC1271(bytes32 hash, uint256 signerPrivKey) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(abi.encode(OF_MSG_TYPEHASH, hash));
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            IERC5267(address(account)).eip712Domain();
        bytes32 domainSeparator = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), chainId, verifyingContract
            )
        );
        bytes32 digest = domainSeparator.toTypedDataHash(structHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPrivKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildUserOp(bytes memory callData, uint256 signerPrivKey)
        internal
        view
        returns (UserOperation memory op)
    {
        op = UserOperation({
            sender: address(account),
            nonce: entryPoint.getNonce(address(account), 0),
            initCode: bytes(""),
            callData: callData,
            callGasLimit: 200_000,
            verificationGasLimit: 200_000,
            preVerificationGas: 50_000,
            maxFeePerGas: 1 gwei,
            maxPriorityFeePerGas: 1 gwei,
            paymasterAndData: bytes(""),
            signature: bytes("")
        });
        bytes32 msgHash = ECDSA.toEthSignedMessageHash(entryPoint.getUserOpHash(op));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPrivKey, msgHash);
        op.signature = abi.encodePacked(r, s, v);
    }

    function testERC7201SlotFormula() public {
        bytes32 expected = keccak256(
            abi.encode(uint256(keccak256("openfort.storage.BaseOpenfortAccount.SessionKeyWhitelist")) - 1)
        ) & ~bytes32(uint256(0xff));
        assertEq(expected, 0xe7534c8b8e2021032322663c62277f30a33e5f80d4413e043ebb3879b6808800);
    }

    function testWhitelistedAndLimitedSessionKeysRejectedByIsValidSignature() public {
        bytes32 permitHash = keccak256("USDC permit(owner, attacker, 50000e6)");
        bytes memory skSig = _signERC1271(permitHash, sessionKeyPriv);

        // 1) Whitelisted + use-limited session key must be rejected by ERC-1271.
        address[] memory whitelist = new address[](1);
        whitelist[0] = address(oldGame);
        vm.prank(ownerAddr);
        account.registerSessionKey(sessionKey, 0, uint48(block.timestamp + 1 days), 1, whitelist);
        assertEq(account.isValidSignature(permitHash, skSig), INVALID_SIG);

        // 2) Non-whitelisted but use-limited session key must also be rejected by ERC-1271.
        vm.prank(ownerAddr);
        account.revokeSessionKey(sessionKey);
        address[] memory emptyWhitelist;
        vm.prank(ownerAddr);
        account.registerSessionKey(sessionKey, 0, uint48(block.timestamp + 1 days), 100, emptyWhitelist);
        assertEq(account.isValidSignature(permitHash, skSig), INVALID_SIG);

        // 3) Unrestricted master session key (no whitelist, max limit) within window is accepted.
        vm.prank(ownerAddr);
        account.revokeSessionKey(sessionKey);
        vm.prank(ownerAddr);
        account.registerSessionKey(sessionKey, 0, uint48(block.timestamp + 1 days), type(uint48).max, emptyWhitelist);
        assertEq(account.isValidSignature(permitHash, skSig), MAGICVALUE);

        // 4) Owner signature remains valid.
        bytes memory ownerSig = _signERC1271(permitHash, ownerKey);
        assertEq(account.isValidSignature(permitHash, ownerSig), MAGICVALUE);
    }

    function testRevokedAndReRegisteredSessionKeyCannotReuseOldWhitelist() public {
        address[] memory oldWhitelist = new address[](1);
        oldWhitelist[0] = address(oldGame);
        vm.prank(ownerAddr);
        account.registerSessionKey(sessionKey, 0, uint48(block.timestamp + 1 days), 5, oldWhitelist);

        // Session key can initially call oldGame.
        UserOperation[] memory ops = new UserOperation[](1);
        bytes memory callOldGame = abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(oldGame), 0, abi.encodeWithSignature("count()")
        );
        ops[0] = _buildUserOp(callOldGame, sessionKeyPriv);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(oldGame.counters(address(account)), 1);

        // Revoke and re-register the same key with a new whitelist containing only newGame.
        vm.prank(ownerAddr);
        account.revokeSessionKey(sessionKey);

        address[] memory newWhitelist = new address[](1);
        newWhitelist[0] = address(newGame);
        vm.prank(ownerAddr);
        account.registerSessionKey(sessionKey, 0, uint48(block.timestamp + 1 days), 5, newWhitelist);

        // Calling oldGame with the re-registered key must fail signature validation (AA24).
        ops[0] = _buildUserOp(callOldGame, sessionKeyPriv);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOps(ops, beneficiary);
        assertEq(oldGame.counters(address(account)), 1);

        // Calling executeBatch mixing newGame and oldGame must also fail (AA24).
        address[] memory batchTargets = new address[](2);
        batchTargets[0] = address(newGame);
        batchTargets[1] = address(oldGame);
        uint256[] memory batchValues = new uint256[](2);
        bytes[] memory batchData = new bytes[](2);
        batchData[0] = abi.encodeWithSignature("count()");
        batchData[1] = abi.encodeWithSignature("count()");
        bytes memory callBatch =
            abi.encodeWithSignature("executeBatch(address[],uint256[],bytes[])", batchTargets, batchValues, batchData);
        ops[0] = _buildUserOp(callBatch, sessionKeyPriv);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint.handleOps(ops, beneficiary);

        // Calling newGame succeeds.
        bytes memory callNewGame = abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(newGame), 0, abi.encodeWithSignature("count()")
        );
        ops[0] = _buildUserOp(callNewGame, sessionKeyPriv);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(newGame.counters(address(account)), 1);
    }
}
