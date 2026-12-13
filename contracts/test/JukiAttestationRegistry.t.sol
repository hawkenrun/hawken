// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../JukiAttestationRegistry.sol";
import "./MockJukiToken.sol";

/// @notice Proves the registry's security properties: the token is only ever
/// read or burned (never transferred to the contract or a treasury), the
/// hold-to-use gate and optional burn both enforce correctly, attestations are
/// immutable, and owner controls cannot touch user funds.
contract JukiAttestationRegistryTest is Test {
    MockJukiToken token;
    JukiAttestationRegistry registry;

    address owner = address(this);
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    uint256 constant MIN_HOLD = 1_000 ether;
    uint256 constant FEE = 10 ether;

    bytes32 constant AID = keccak256("attestation-1");
    bytes32 constant PACK = keccak256("pack-digest");
    bytes32 constant VERDICT = keccak256("verdict-digest");

    function setUp() public {
        token = new MockJukiToken();
        registry = new JukiAttestationRegistry(address(token), MIN_HOLD, FEE);
    }

    function _attestAs(address who) internal {
        vm.prank(who);
        registry.attest(AID, PACK, VERDICT, 2, "0.1.0");
    }

    // --- constructor / config -------------------------------------------

    function test_constructor_sets_state() public view {
        assertEq(address(registry.token()), address(token));
        assertEq(registry.minHolding(), MIN_HOLD);
        assertEq(registry.attestFee(), FEE);
        assertEq(registry.owner(), owner);
    }

    function test_constructor_rejects_zero_token() public {
        vm.expectRevert(JukiAttestationRegistry.ZeroToken.selector);
        new JukiAttestationRegistry(address(0), MIN_HOLD, FEE);
    }

    // --- hold-to-use gate ------------------------------------------------

    function test_attest_reverts_without_holding() public {
        token.mint(alice, MIN_HOLD); // holds enough...
        vm.prank(alice);
        token.approve(address(registry), FEE); // ...and approves fee
        // bob holds nothing
        vm.expectRevert(
            abi.encodeWithSelector(
                JukiAttestationRegistry.InsufficientHolding.selector, 0, MIN_HOLD
            )
        );
        _attestAs(bob);
    }

    function test_canAttest_tracks_balance() public {
        assertFalse(registry.canAttest(alice));
        token.mint(alice, MIN_HOLD);
        assertTrue(registry.canAttest(alice));
    }

    function test_holding_is_read_not_moved() public {
        // Holder keeps their tokens minus only the burn fee.
        token.mint(alice, MIN_HOLD);
        vm.prank(alice);
        token.approve(address(registry), FEE);
        _attestAs(alice);
        assertEq(token.balanceOf(alice), MIN_HOLD - FEE);
        // The registry never holds tokens.
        assertEq(token.balanceOf(address(registry)), 0);
    }

    // --- optional burn ---------------------------------------------------

    function test_attest_burns_fee_and_reduces_supply() public {
        token.mint(alice, MIN_HOLD);
        vm.prank(alice);
        token.approve(address(registry), FEE);
        uint256 supplyBefore = token.totalSupply();
        _attestAs(alice);
        assertEq(token.totalSupply(), supplyBefore - FEE);
        assertEq(registry.totalBurned(), FEE);
    }

    function test_attest_reverts_without_allowance() public {
        token.mint(alice, MIN_HOLD); // holds, but no approve
        vm.expectRevert(
            abi.encodeWithSelector(
                JukiAttestationRegistry.InsufficientAllowance.selector, 0, FEE
            )
        );
        _attestAs(alice);
    }

    function test_zero_fee_is_pure_hold_to_use() public {
        registry.setFee(0);
        token.mint(alice, MIN_HOLD);
        // No approve needed when fee is zero.
        _attestAs(alice);
        assertTrue(registry.isAttested(AID));
        assertEq(token.balanceOf(alice), MIN_HOLD); // nothing burned
        assertEq(registry.totalBurned(), 0);
    }

    function test_zero_min_holding_allows_anyone() public {
        registry.setMinHolding(0);
        registry.setFee(0);
        _attestAs(bob); // bob holds nothing, fee is zero
        assertTrue(registry.isAttested(AID));
    }

    // --- recording / immutability ---------------------------------------

    function test_attest_records_and_indexes() public {
        token.mint(alice, MIN_HOLD);
        vm.prank(alice);
        token.approve(address(registry), FEE);
        _attestAs(alice);

        (
            address attester,
            bytes32 packDigest,
            bytes32 verdictDigest,
            uint32 mismatchCount,
            ,
            string memory toolVersion
        ) = registry.attestations(AID);
        assertEq(attester, alice);
        assertEq(packDigest, PACK);
        assertEq(verdictDigest, VERDICT);
        assertEq(mismatchCount, 2);
        assertEq(toolVersion, "0.1.0");
        assertEq(registry.latestForPack(PACK), AID);
        assertEq(registry.totalAttestations(), 1);
    }

    function test_attest_is_immutable() public {
        registry.setMinHolding(0);
        registry.setFee(0);
        _attestAs(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                JukiAttestationRegistry.AlreadyAttested.selector, AID
            )
        );
        _attestAs(bob); // same AID, different caller: rejected
    }

    // --- owner controls cannot touch funds -------------------------------

    function test_only_owner_can_set_params() public {
        vm.prank(alice);
        vm.expectRevert(JukiAttestationRegistry.NotOwner.selector);
        registry.setFee(1);

        vm.prank(alice);
        vm.expectRevert(JukiAttestationRegistry.NotOwner.selector);
        registry.setMinHolding(1);

        vm.prank(alice);
        vm.expectRevert(JukiAttestationRegistry.NotOwner.selector);
        registry.transferOwnership(alice);
    }

    function test_owner_setters_work() public {
        registry.setFee(5 ether);
        assertEq(registry.attestFee(), 5 ether);
        registry.setMinHolding(2_000 ether);
        assertEq(registry.minHolding(), 2_000 ether);
        registry.transferOwnership(bob);
        assertEq(registry.owner(), bob);
    }

    /// @dev The registry exposes no path that moves a user's balance other than
    /// the burn the caller approved. There is no function that transfers tokens
    /// to the owner or the contract, so a malicious owner cannot drain holders.
    function test_owner_cannot_move_user_funds() public {
        token.mint(alice, MIN_HOLD);
        vm.prank(alice);
        token.approve(address(registry), FEE);

        // Owner changes params then attests as themselves — alice's balance is
        // untouched by any owner action.
        registry.setFee(0);
        registry.setMinHolding(0);
        uint256 aliceBefore = token.balanceOf(alice);

        vm.prank(owner);
        registry.attest(keccak256("other"), PACK, VERDICT, 0, "0.1.0");

        assertEq(token.balanceOf(alice), aliceBefore);
    }
}
