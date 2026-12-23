// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReputationBadge} from "../src/ReputationBadge.sol";

contract ReputationBadgeTest is Test {
    ReputationBadge badge;
    uint256 constant ATTESTOR_KEY = 0xA11CE;
    uint256 constant GH = 583231;
    address owner = makeAddr("owner");
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    function setUp() public {
        vm.warp(1_800_000_000);
        badge = new ReputationBadge(owner, vm.addr(ATTESTOR_KEY));
    }

    function _att(address wallet, uint256 gh, uint8 score) internal view returns (ReputationBadge.Attestation memory) {
        return ReputationBadge.Attestation({
            wallet: wallet,
            githubId: gh,
            username: "octocat",
            score: score,
            issuedAt: uint64(block.timestamp),
            deadline: uint64(block.timestamp + 10 minutes)
        });
    }

    function _sign(uint256 key, ReputationBadge.Attestation memory a) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, badge.hashAttestation(a));
        return abi.encodePacked(r, s, v);
    }

    function _claim(address wallet, uint256 gh, uint8 score) internal returns (uint256) {
        ReputationBadge.Attestation memory a = _att(wallet, gh, score);
        bytes memory sig = _sign(ATTESTOR_KEY, a);
        vm.prank(wallet);
        return badge.claim(a, sig);
    }

    function _expectRevertClaim(ReputationBadge.Attestation memory a, uint256 key, bytes4 err) internal {
        bytes memory sig = _sign(key, a);
        vm.prank(a.wallet);
        vm.expectRevert(err);
        badge.claim(a, sig);
    }

    function test_FirstMinterIsRecorded() public {
        // v1 regression: token id 0 made hasBadge() false for the very first user.
        assertFalse(badge.hasBadge(alice));
        assertEq(_claim(alice, GH, 72), 1);
        assertTrue(badge.hasBadge(alice));
        assertEq(badge.ownerOf(1), alice);
        assertEq(badge.badge(1).score, 72);
    }

    function test_RefreshUpdatesSameToken() public {
        uint256 id = _claim(alice, GH, 40);
        skip(1);
        assertEq(_claim(alice, GH, 90), id);
        assertEq(badge.balanceOf(alice), 1);
        assertEq(badge.badge(id).score, 90);
    }

    function test_RevertWhen_Replayed() public {
        _claim(alice, GH, 72);
        _expectRevertClaim(_att(alice, GH, 72), ATTESTOR_KEY, ReputationBadge.StaleAttestation.selector);
    }

    function test_RevertWhen_ReplayedAfterBurn() public {
        uint256 id = _claim(alice, GH, 72);
        vm.prank(alice);
        badge.burn(id);
        _expectRevertClaim(_att(alice, GH, 72), ATTESTOR_KEY, ReputationBadge.StaleAttestation.selector);
    }

    function test_RevertWhen_CallerIsNotAttestedWallet() public {
        ReputationBadge.Attestation memory a = _att(alice, GH, 72);
        bytes memory sig = _sign(ATTESTOR_KEY, a);
        vm.prank(bob);
        vm.expectRevert(ReputationBadge.NotAttestedWallet.selector);
        badge.claim(a, sig);
    }

    function test_RevertWhen_Expired() public {
        ReputationBadge.Attestation memory a = _att(alice, GH, 72);
        skip(10 minutes + 1);
        _expectRevertClaim(a, ATTESTOR_KEY, ReputationBadge.AttestationExpired.selector);
    }

    function testFuzz_RevertWhen_SignedByAnyoneElse(uint256 key) public {
        key = boundPrivateKey(key);
        vm.assume(key != ATTESTOR_KEY);
        _expectRevertClaim(_att(alice, GH, 72), key, ReputationBadge.InvalidSignature.selector);
    }

    function testFuzz_RevertWhen_ScoreTampered(uint8 tampered) public {
        tampered = uint8(bound(tampered, 0, 100));
        vm.assume(tampered != 72);
        ReputationBadge.Attestation memory a = _att(alice, GH, 72);
        bytes memory sig = _sign(ATTESTOR_KEY, a);
        a.score = tampered;
        vm.prank(alice);
        vm.expectRevert(ReputationBadge.InvalidSignature.selector);
        badge.claim(a, sig);
    }

    function test_RevertWhen_SignedForAnotherChainOrContract() public {
        ReputationBadge.Attestation memory a = _att(alice, GH, 72);
        bytes memory sig = _sign(ATTESTOR_KEY, a);

        ReputationBadge other = new ReputationBadge(owner, vm.addr(ATTESTOR_KEY));
        vm.prank(alice);
        vm.expectRevert(ReputationBadge.InvalidSignature.selector);
        other.claim(a, sig);

        vm.chainId(999);
        vm.prank(alice);
        vm.expectRevert(ReputationBadge.InvalidSignature.selector);
        badge.claim(a, sig);
    }

    function testFuzz_RevertWhen_ScoreAbove100(uint8 score) public {
        score = uint8(bound(score, 101, 255));
        _expectRevertClaim(_att(alice, GH, score), ATTESTOR_KEY, ReputationBadge.InvalidScore.selector);
    }

    function test_RevertWhen_UsernameBreaksJson() public {
        ReputationBadge.Attestation memory a = _att(alice, GH, 72);
        a.username = 'x","image":"evil';
        _expectRevertClaim(a, ATTESTOR_KEY, ReputationBadge.InvalidUsername.selector);
        a.username = "";
        _expectRevertClaim(a, ATTESTOR_KEY, ReputationBadge.InvalidUsername.selector);
    }

    function test_OneWalletPerGithubAndViceVersa() public {
        _claim(alice, GH, 72);
        skip(1);
        _expectRevertClaim(_att(bob, GH, 72), ATTESTOR_KEY, ReputationBadge.GithubAlreadyLinked.selector);
        _expectRevertClaim(_att(alice, GH + 1, 72), ATTESTOR_KEY, ReputationBadge.WalletAlreadyLinked.selector);
        _claim(bob, GH + 1, 60);
        skip(1);
        _expectRevertClaim(_att(bob, GH, 72), ATTESTOR_KEY, ReputationBadge.GithubAlreadyLinked.selector);
    }

    function test_BurnLetsGithubMoveWallet() public {
        uint256 id = _claim(alice, GH, 72);
        vm.prank(alice);
        badge.burn(id);
        assertFalse(badge.hasBadge(alice));
        skip(1);
        assertEq(_claim(bob, GH, 72), 2);
        assertEq(badge.badgeOfGithub(GH), 2);
    }

    function test_RevertWhen_BurningSomeoneElsesBadge() public {
        uint256 id = _claim(alice, GH, 72);
        vm.prank(bob);
        vm.expectRevert(ReputationBadge.NotBadgeOwner.selector);
        badge.burn(id);
    }

    function test_Soulbound() public {
        uint256 id = _claim(alice, GH, 72);
        assertTrue(badge.locked(id));
        assertTrue(badge.supportsInterface(0xb45a3c0e));
        vm.startPrank(alice);
        vm.expectRevert(ReputationBadge.Soulbound.selector);
        badge.transferFrom(alice, bob, id);
        badge.approve(bob, id);
        vm.stopPrank();
        vm.prank(bob);
        vm.expectRevert(ReputationBadge.Soulbound.selector);
        badge.safeTransferFrom(alice, bob, id);
    }

    function test_AttestorRotation() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        badge.setAttestor(alice);

        vm.startPrank(owner);
        vm.expectRevert(ReputationBadge.ZeroAddress.selector);
        badge.setAttestor(address(0));
        badge.setAttestor(vm.addr(0xB0B));
        vm.stopPrank();

        _expectRevertClaim(_att(alice, GH, 72), ATTESTOR_KEY, ReputationBadge.InvalidSignature.selector);
    }

    function test_Tiers() public view {
        assertEq(badge.tierOf(49), "Bronze");
        assertEq(badge.tierOf(50), "Silver");
        assertEq(badge.tierOf(70), "Gold");
        assertEq(badge.tierOf(85), "Platinum");
    }

    function test_TokenURIIsOnChainJson() public {
        uint256 id = _claim(alice, GH, 72);
        string memory json = string(_decode64(_strip(badge.tokenURI(id), 29)));
        assertEq(vm.parseJsonString(json, ".name"), "GitHub Reputation: octocat");
        assertEq(vm.parseJsonString(json, ".attributes[0].value"), "Gold");
        assertEq(vm.parseJsonUint(json, ".attributes[1].value"), 72);
    }

    function _strip(string memory s, uint256 n) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        bytes memory out = new bytes(b.length - n);
        for (uint256 i = n; i < b.length; i++) {
            out[i - n] = b[i];
        }
        return string(out);
    }

    function _decode64(string memory s) internal pure returns (bytes memory out) {
        bytes memory b = bytes(s);
        uint256 pad = b[b.length - 1] == "=" ? (b[b.length - 2] == "=" ? 2 : 1) : 0;
        out = new bytes((b.length / 4) * 3 - pad);
        uint256 o;
        for (uint256 i = 0; i < b.length; i += 4) {
            uint256 n = (_v(b[i]) << 18) | (_v(b[i + 1]) << 12) | (_v(b[i + 2]) << 6) | _v(b[i + 3]);
            if (o < out.length) out[o++] = bytes1(uint8(n >> 16));
            if (o < out.length) out[o++] = bytes1(uint8(n >> 8));
            if (o < out.length) out[o++] = bytes1(uint8(n));
        }
    }

    function _v(bytes1 c) internal pure returns (uint256) {
        if (c >= "A" && c <= "Z") return uint8(c) - 65;
        if (c >= "a" && c <= "z") return uint8(c) - 71;
        if (c >= "0" && c <= "9") return uint8(c) + 4;
        if (c == "+") return 62;
        if (c == "/") return 63;
        return 0;
    }
}
