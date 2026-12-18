// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.29;

import {Deploy} from "test/foundry/UpgradeToEPv9/Deploy.t.sol";
import {IEntryPoint} from "lib/account-abstraction-v09/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "lib/account-abstraction-v09/contracts/interfaces/PackedUserOperation.sol";
import {TestCounter} from "account-abstraction/test/TestCounter.sol";
import {
    UpgradeableOpenfortAccount as UpgradeableOpenfortAccountV9
} from "contracts/coreV9/upgradeable/UpgradeableOpenfortAccount.sol";

/**
 * @title SessionKeyV9SecurityRegressionTest
 * @notice Regression tests for GHSA-x6qf-pxr4-rmcm on EntryPoint v0.9 BaseOpenfortAccount:
 *  1) Whitelisted or use-limited session keys must be rejected by ERC-1271 isValidSignature.
 *  2) Unrestricted master session keys within validity window remain accepted by isValidSignature.
 *  3) Revoking and re-registering a session key must invalidate its previous whitelist entries.
 */
contract SessionKeyV9SecurityRegressionTest is Deploy {
    bytes4 internal constant MAGICVALUE = 0x1626ba7e;
    bytes4 internal constant INVALID_SIG = 0xffffffff;
    bytes32 internal constant OF_MSG_TYPEHASH = 0x57159f03b9efda178eab2037b2ec0b51ce11be0051b8a2a9992c29dc260e4a30;

    address internal _RandomOwner;
    uint256 internal _RandomOwnerPK;
    bytes32 internal _RandomOwnerSalt;
    UpgradeableOpenfortAccountV9 internal _RandomOwnerSC;

    address internal SK;
    uint256 internal SK_PK;
    TestCounter internal oldGame;
    TestCounter internal newGame;

    function setUp() public override {
        super.setUp();
        (_RandomOwner, _RandomOwnerPK) = makeAddrAndKey("v9Owner");
        (SK, SK_PK) = makeAddrAndKey("v9SessionKey");
        _RandomOwnerSalt = keccak256(abi.encodePacked("v9-sec-regression-1"));

        vm.prank(_RandomOwner);
        address accountAddr = openfortFactoryV9.createAccountWithNonce(_RandomOwner, _RandomOwnerSalt, false);
        _RandomOwnerSC = UpgradeableOpenfortAccountV9(payable(accountAddr));
        _deal(accountAddr, 5 ether);

        oldGame = new TestCounter();
        newGame = new TestCounter();
    }

    function _relayUserOpV9(PackedUserOperation memory _userOp) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _userOp;

        vm.prank(_OpenfortAdmin, _OpenfortAdmin);
        entryPointV9.handleOps(ops, payable(_OpenfortAdmin));
    }

    function _signERC1271V9(bytes32 hash, uint256 pk) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(abi.encode(OF_MSG_TYPEHASH, hash));
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            _RandomOwnerSC.eip712Domain();
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifyingContract
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function testV9_WhitelistedAndLimitedSessionKeysRejectedByIsValidSignature() external {
        bytes32 permitHash = keccak256("USDC permit(owner, attacker, 50000e6)");
        bytes memory skSig = _signERC1271V9(permitHash, SK_PK);

        // 1) Whitelisted + limited key rejected
        address[] memory whitelist = new address[](1);
        whitelist[0] = address(oldGame);
        vm.prank(_RandomOwner);
        _RandomOwnerSC.registerSessionKey(SK, 0, uint48(block.timestamp + 1 days), 1, whitelist);
        assertEq(_RandomOwnerSC.isValidSignature(permitHash, skSig), INVALID_SIG);

        // 2) Non-whitelisted use-limited key rejected
        vm.prank(_RandomOwner);
        _RandomOwnerSC.revokeSessionKey(SK);
        address[] memory emptyWhitelist;
        vm.prank(_RandomOwner);
        _RandomOwnerSC.registerSessionKey(SK, 0, uint48(block.timestamp + 1 days), 100, emptyWhitelist);
        assertEq(_RandomOwnerSC.isValidSignature(permitHash, skSig), INVALID_SIG);

        // 3) Unrestricted master session key accepted
        vm.prank(_RandomOwner);
        _RandomOwnerSC.revokeSessionKey(SK);
        vm.prank(_RandomOwner);
        _RandomOwnerSC.registerSessionKey(SK, 0, uint48(block.timestamp + 1 days), type(uint48).max, emptyWhitelist);
        assertEq(_RandomOwnerSC.isValidSignature(permitHash, skSig), MAGICVALUE);

        // 4) Owner accepted
        bytes memory ownerSig = _signERC1271V9(permitHash, _RandomOwnerPK);
        assertEq(_RandomOwnerSC.isValidSignature(permitHash, ownerSig), MAGICVALUE);
    }

    function testV9_RevokedAndReRegisteredSessionKeyCannotReuseOldWhitelist() external {
        address[] memory oldWhitelist = new address[](1);
        oldWhitelist[0] = address(oldGame);
        vm.prank(_RandomOwner);
        _RandomOwnerSC.registerSessionKey(SK, 0, uint48(block.timestamp + 1 days), 5, oldWhitelist);

        // Initial execution to oldGame succeeds.
        bytes memory callOldGame = abi.encodeWithSelector(
            _RandomOwnerSC.execute.selector, address(oldGame), 0, abi.encodeWithSignature("count()")
        );
        (, PackedUserOperation memory userOp) = _getFreshUserOp(address(_RandomOwnerSC));
        userOp = _populateUserOpV9(
            userOp, callOldGame, _packAccountGasLimits(400_000, 600_000), 800_000, _packGasFees(15 gwei, 80 gwei), hex""
        );
        userOp.signature = _signUserOp(_getUserOpHashV9(userOp), SK_PK);
        _relayUserOpV9(userOp);
        assertEq(oldGame.counters(address(_RandomOwnerSC)), 1);

        // Revoke and re-register with newGame only.
        vm.prank(_RandomOwner);
        _RandomOwnerSC.revokeSessionKey(SK);

        address[] memory newWhitelist = new address[](1);
        newWhitelist[0] = address(newGame);
        vm.prank(_RandomOwner);
        _RandomOwnerSC.registerSessionKey(SK, 0, uint48(block.timestamp + 1 days), 5, newWhitelist);

        // Calling oldGame must now fail with AA24 signature error.
        (, PackedUserOperation memory oldOp) = _getFreshUserOp(address(_RandomOwnerSC));
        oldOp = _populateUserOpV9(
            oldOp, callOldGame, _packAccountGasLimits(400_000, 600_000), 800_000, _packGasFees(15 gwei, 80 gwei), hex""
        );
        oldOp.signature = _signUserOp(_getUserOpHashV9(oldOp), SK_PK);

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = oldOp;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(_OpenfortAdmin, _OpenfortAdmin);
        entryPointV9.handleOps(ops, payable(_OpenfortAdmin));
        assertEq(oldGame.counters(address(_RandomOwnerSC)), 1);

        // Calling newGame succeeds.
        bytes memory callNewGame = abi.encodeWithSelector(
            _RandomOwnerSC.execute.selector, address(newGame), 0, abi.encodeWithSignature("count()")
        );
        (, PackedUserOperation memory newOp) = _getFreshUserOp(address(_RandomOwnerSC));
        newOp = _populateUserOpV9(
            newOp, callNewGame, _packAccountGasLimits(400_000, 600_000), 800_000, _packGasFees(15 gwei, 80 gwei), hex""
        );
        newOp.signature = _signUserOp(_getUserOpHashV9(newOp), SK_PK);
        _relayUserOpV9(newOp);
        assertEq(newGame.counters(address(_RandomOwnerSC)), 1);
    }
}
