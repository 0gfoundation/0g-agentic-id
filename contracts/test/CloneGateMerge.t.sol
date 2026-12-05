// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC721Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";

import {AgenticIDTestBase} from "./AgenticIDTestBase.sol";
import {
    CloneGate,
    CloneGateNotTrustedAttestor,
    CloneGateLineageAlreadySet,
    CloneGateInvalidLineage
} from "../src/CloneGate.sol";
import {ICloneMergeAuthorizer} from "../src/interfaces/ICloneMergeAuthorizer.sol";

/// @dev A policy without ICloneMergeAuthorizer: only canClone, with a
///      settable verdict that holds only for the expected arguments.
contract LegacyPolicy {
    bool public allow;
    uint256 public eSource;
    address public eTarget;

    function set(bool a, uint256 source, address target) external {
        allow = a;
        eSource = source;
        eTarget = target;
    }

    function canClone(uint256 s, address t, address c, bytes calldata d)
        external
        view
        returns (bool)
    {
        return allow && s == eSource && t == eTarget && c == eTarget && d.length == 0;
    }
}

/// @dev A policy announcing ICloneMergeAuthorizer, whose canClone and
///      canMerge answer differently so the test sees which one was asked.
contract MergePolicy is ICloneMergeAuthorizer, IERC165 {
    bool public cloneVerdict;
    bool public mergeVerdict;
    uint256 public eSource;
    uint256 public eClone;
    address public eOwner;

    function set(bool c, bool m, uint256 source, uint256 clone, address cloneOwner) external {
        cloneVerdict = c;
        mergeVerdict = m;
        eSource = source;
        eClone = clone;
        eOwner = cloneOwner;
    }

    function canClone(uint256, address, address, bytes calldata) external view returns (bool) {
        return cloneVerdict;
    }

    function canMerge(uint256 s, uint256 c, address o) external view returns (bool) {
        return mergeVerdict && s == eSource && c == eClone && o == eOwner;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(ICloneMergeAuthorizer).interfaceId || id == type(IERC165).interfaceId;
    }
}

contract RevertingMergePolicy is ICloneMergeAuthorizer, IERC165 {
    error Closed();

    function canClone(uint256, address, address, bytes calldata) external pure returns (bool) {
        return true;
    }

    function canMerge(uint256, uint256, address) external pure returns (bool) {
        revert Closed();
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(ICloneMergeAuthorizer).interfaceId || id == type(IERC165).interfaceId;
    }
}

contract RevertingLegacyPolicy {
    function canClone(uint256, address, address, bytes calldata) external pure returns (bool) {
        revert("closed");
    }
}

/// @dev Answers every call with the word 2 — not an ABI `true`.
contract MalformedPolicy {
    fallback() external {
        assembly {
            mstore(0, 2)
            return(0, 32)
        }
    }
}

/// @notice CloneGate 1.2.0: the upstream-merge verdict (`mergeAllowed`) and
///         the lineage backfill (`recordCloneSource`).
contract CloneGateMergeTest is AgenticIDTestBase {
    CloneGate internal gate;

    address internal buyer = address(0xB0B);
    address internal stranger = address(0xEA11);

    function setUp() public override {
        super.setUp();
        _whitelistAttestor();
        // Canonical ids start at 0 here, and cloneSourceOf uses 0 for "no
        // source": take id 0 so sources are non-zero and lineage checks bite.
        // (Deployed AgenticIDs never hold agent 0 — the canonical counter
        // was past it before they existed.)
        _mintWithSealSalt(address(0xD1), 0x99);
        CloneGate impl = new CloneGate();
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl), abi.encodeCall(CloneGate.initialize, (address(agenticId)))
        );
        gate = CloneGate(address(proxy));
        vm.prank(owner);
        trustRegistry.addTrustedAttestor(address(gate));
    }

    /// @dev Source minted to `owner`; the source owner clones it to `to`.
    function _sourceAndClone(address to) internal returns (uint256 sourceId, uint256 cloneId) {
        bytes32 dataHash;
        (sourceId, dataHash) = _mintWithSeal(owner);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = dataHash;
        bytes[] memory keys = new bytes[](1);
        keys[0] = hex"beef";
        vm.prank(attestor);
        cloneId = gate.cloneFrom(
            sourceId, to, hashes, keys, address(0x5EA1), bytes32(uint256(0xF00D)), owner, ""
        );
    }

    function _setPolicy(uint256 sourceId, address policy) internal {
        vm.prank(agenticId.ownerOf(sourceId));
        gate.setCloneAuthorizer(sourceId, policy);
    }

    function _assertMerge(uint256 cloneId, uint256 expectSource, bool expectAllowed, string memory why)
        internal
        view
    {
        (uint256 src, bool ok) = gate.mergeAllowed(cloneId);
        assertEq(src, expectSource, string.concat(why, ": source"));
        assertEq(ok, expectAllowed, why);
    }

    // ── mergeAllowed: owners ──────────────────────────────────────────────────

    function test_mergeAllowed_notAClone() public {
        (uint256 agentId,) = _mintWithSeal(owner);
        _assertMerge(agentId, 0, false, "no recorded source");
        _assertMerge(999, 0, false, "nonexistent token");
    }

    function test_mergeAllowed_sameOwnerNeedsNoPolicy() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(owner);
        _assertMerge(cloneId, sourceId, true, "clone owner is the source owner");
    }

    function test_mergeAllowed_otherOwnerNeedsPolicy() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(buyer);
        _assertMerge(cloneId, sourceId, false, "no policy");

        LegacyPolicy p = new LegacyPolicy();
        _setPolicy(sourceId, address(p));
        p.set(true, sourceId, buyer);
        _assertMerge(cloneId, sourceId, true, "policy allows the clone owner");
    }

    /// @dev The clone changing hands: the new owner is judged afresh.
    function test_mergeAllowed_cloneTransferred() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(owner);
        LegacyPolicy p = new LegacyPolicy();
        _setPolicy(sourceId, address(p));
        p.set(true, sourceId, buyer);

        vm.prank(owner);
        agenticId.transferFrom(owner, stranger, cloneId);
        _assertMerge(cloneId, sourceId, false, "new clone owner has no grant");

        p.set(true, sourceId, stranger);
        _assertMerge(cloneId, sourceId, true, "new clone owner granted");
    }

    /// @dev The source changing hands clears its policy; the clone's owner is
    ///      no longer the source's owner.
    function test_mergeAllowed_sourceTransferred() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(owner);
        LegacyPolicy p = new LegacyPolicy();
        _setPolicy(sourceId, address(p));
        p.set(true, sourceId, owner);

        vm.prank(owner);
        agenticId.transferFrom(owner, stranger, sourceId);
        _assertMerge(cloneId, sourceId, false, "old policy dormant, owners differ");

        _setPolicy(sourceId, address(p)); // the new source owner opts in
        _assertMerge(cloneId, sourceId, true, "new source owner's policy allows");
    }

    // ── mergeAllowed: which policy question ───────────────────────────────────

    function test_mergeAllowed_asksCanMergeWhenAnnounced() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(buyer);
        MergePolicy p = new MergePolicy();
        _setPolicy(sourceId, address(p));

        p.set(true, false, sourceId, cloneId, buyer);
        _assertMerge(cloneId, sourceId, false, "canMerge no, canClone yes");

        p.set(false, true, sourceId, cloneId, buyer);
        _assertMerge(cloneId, sourceId, true, "canMerge yes with (source, clone, cloneOwner)");

        p.set(false, true, sourceId, cloneId, stranger);
        _assertMerge(cloneId, sourceId, false, "canMerge saw another owner");
    }

    function test_mergeAllowed_policyRevertDenies() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(buyer);
        _setPolicy(sourceId, address(new RevertingLegacyPolicy()));
        _assertMerge(cloneId, sourceId, false, "canClone reverted");

        _setPolicy(sourceId, address(new RevertingMergePolicy()));
        _assertMerge(cloneId, sourceId, false, "canMerge reverted (no fallback to canClone)");
    }

    function test_mergeAllowed_malformedAnswerDenies() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(buyer);
        _setPolicy(sourceId, address(new MalformedPolicy()));
        _assertMerge(cloneId, sourceId, false, "word 2 is not true");

        _setPolicy(sourceId, address(0xD00D)); // no code: empty answer
        _assertMerge(cloneId, sourceId, false, "empty answer");
    }

    // ── recordCloneSource ─────────────────────────────────────────────────────

    /// @dev A clone minted outside the gate (the pre-1.2.0 owner-mode path):
    ///      registerWithSeal directly, no lineage.
    function _outsideClone(address to) internal returns (uint256 sourceId, uint256 cloneId) {
        (sourceId,) = _mintWithSeal(owner);
        (cloneId,) = _mintWithSealSalt(to, 1);
    }

    function test_recordCloneSource_backfills() public {
        (uint256 sourceId, uint256 cloneId) = _outsideClone(buyer);
        assertEq(gate.cloneSourceOf(cloneId), 0, "precondition: no lineage");

        vm.expectEmit(true, true, true, true, address(gate));
        emit CloneGate.ClonedFrom(sourceId, cloneId, buyer, owner);
        vm.prank(attestor);
        gate.recordCloneSource(sourceId, cloneId, buyer, owner);

        assertEq(gate.cloneSourceOf(cloneId), sourceId, "lineage recorded");
        _assertMerge(cloneId, sourceId, false, "backfilled clone follows the same rule");
    }

    function test_recordCloneSource_trustedAttestorOnly() public {
        (uint256 sourceId, uint256 cloneId) = _outsideClone(buyer);
        vm.prank(owner);
        vm.expectRevert(CloneGateNotTrustedAttestor.selector);
        gate.recordCloneSource(sourceId, cloneId, buyer, owner);
    }

    function test_recordCloneSource_neverOverwrites() public {
        (uint256 sourceId, uint256 cloneId) = _sourceAndClone(buyer); // gate lineage
        (uint256 other,) = _mintWithSealSalt(owner, 7);
        vm.prank(attestor);
        vm.expectRevert(
            abi.encodeWithSelector(CloneGateLineageAlreadySet.selector, cloneId, sourceId)
        );
        gate.recordCloneSource(other, cloneId, buyer, owner);
    }

    function test_recordCloneSource_rejectsBadPairs() public {
        (uint256 sourceId, uint256 cloneId) = _outsideClone(buyer);
        vm.startPrank(attestor);
        vm.expectRevert(abi.encodeWithSelector(CloneGateInvalidLineage.selector, 0, cloneId));
        gate.recordCloneSource(0, cloneId, buyer, owner);
        vm.expectRevert(abi.encodeWithSelector(CloneGateInvalidLineage.selector, cloneId, cloneId));
        gate.recordCloneSource(cloneId, cloneId, buyer, owner);
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, 999));
        gate.recordCloneSource(sourceId, 999, buyer, owner);
        vm.expectRevert(abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, 999));
        gate.recordCloneSource(999, cloneId, buyer, owner);
        vm.stopPrank();
    }
}
