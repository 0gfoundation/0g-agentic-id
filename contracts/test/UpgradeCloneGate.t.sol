// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {UpgradeableBeacon} from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
import {BeaconProxy} from "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";

import {AgenticIDTestBase} from "./AgenticIDTestBase.sol";
import {CloneGateV1_1_0} from "./mocks/CloneGateV1_1_0.sol";
import {CloneGate} from "../src/CloneGate.sol";
import {StandardCloneAuthorizerV1_0_0} from "./mocks/StandardCloneAuthorizerV1_0_0.sol";

/// @notice CloneGate 1.1.0 → 1.2.0 across a real BeaconProxy + UpgradeableBeacon
///         + Timelock upgrade, the pre-upgrade impl being the frozen 1.1.0
///         source (test/mocks/CloneGateV1_1_0.sol). 1.2.0 moves no storage:
///         policies (with their owner-at-set) and lineage written under 1.1.0
///         read the same after the beacon flips, and the new paths — owner
///         clone without a policy, mergeAllowed, recordCloneSource — work on
///         that state. A deployed StandardCloneAuthorizer 1.0.0 (canClone
///         only) keeps answering merges through the canClone fallback.
contract UpgradeCloneGateTest is AgenticIDTestBase {
    TimelockController internal timelock;
    UpgradeableBeacon internal beacon;
    address internal proxy;

    address internal proposer = address(0xBEEF);
    address internal executor = address(0xCAFE);
    address internal buyer = address(0xB0B);

    function setUp() public override {
        // OZ TimelockController treats timestamp 1 as "done": start later.
        vm.warp(1_760_000_000);
        super.setUp();
        _whitelistAttestor();
        _mintWithSealSalt(address(0xD1), 0x99); // take canonical id 0 (see CloneGate.t.sol)

        address[] memory proposers = new address[](1);
        proposers[0] = proposer;
        address[] memory executors = new address[](1);
        executors[0] = executor;
        timelock = new TimelockController(0, proposers, executors, owner);

        beacon = new UpgradeableBeacon(address(new CloneGateV1_1_0()), address(timelock));
        proxy = address(new BeaconProxy(
            address(beacon), abi.encodeCall(CloneGateV1_1_0.initialize, (address(agenticId)))
        ));
        vm.prank(owner);
        trustRegistry.addTrustedAttestor(proxy);
    }

    function _upgrade() internal {
        address newImpl = address(new CloneGate());
        bytes memory call = abi.encodeCall(UpgradeableBeacon.upgradeTo, (newImpl));
        vm.prank(proposer);
        timelock.schedule(address(beacon), 0, call, bytes32(0), bytes32(0), 0);
        vm.prank(executor);
        timelock.execute(address(beacon), 0, call, bytes32(0), bytes32(0));
        assertEq(beacon.implementation(), newImpl, "beacon flipped");
    }

    function _args(bytes32 dataHash) internal pure returns (bytes32[] memory h, bytes[] memory k) {
        h = new bytes32[](1);
        h[0] = dataHash;
        k = new bytes[](1);
        k[0] = hex"beef";
    }

    function test_upgrade_keepsStateAndAddsMerge() public {
        // ── under 1.1.0: a policy clone, and an owner-mode clone minted
        //    outside the gate (registerWithSeal, as the attestor did)
        (uint256 sourceId, bytes32 dataHash) = _mintWithSeal(owner);
        StandardCloneAuthorizerV1_0_0 std100 = new StandardCloneAuthorizerV1_0_0(address(agenticId));
        vm.prank(owner);
        CloneGateV1_1_0(proxy).setCloneAuthorizer(sourceId, address(std100));
        vm.prank(owner);
        std100.grant(sourceId, buyer);

        (bytes32[] memory h, bytes[] memory k) = _args(dataHash);
        vm.prank(attestor);
        uint256 policyClone = CloneGateV1_1_0(proxy).cloneFrom(
            sourceId, buyer, h, k, address(0x5EA1), bytes32(uint256(0xF00D)), buyer, ""
        );
        (uint256 outsideClone,) = _mintWithSealSalt(owner, 1);

        _upgrade();
        CloneGate gate = CloneGate(proxy);
        assertEq(gate.VERSION(), "1.2.0");

        // ── state written under 1.1.0 reads the same
        assertEq(gate.agenticId(), address(agenticId), "agenticId kept");
        assertEq(gate.cloneAuthorizerOf(sourceId), address(std100), "policy kept");
        assertEq(gate.cloneSourceOf(policyClone), sourceId, "lineage kept");
        assertEq(gate.cloneSourceOf(outsideClone), 0, "outside clone has none yet");

        // ── merge verdict on old state, old authorizer via the canClone fallback
        (uint256 src, bool ok) = gate.mergeAllowed(policyClone);
        assertEq(src, sourceId);
        assertTrue(ok, "granted buyer, StandardCloneAuthorizer 1.0.0");
        vm.prank(owner);
        std100.revoke(sourceId, buyer);
        (, ok) = gate.mergeAllowed(policyClone);
        assertFalse(ok, "revoked");

        // ── backfill the outside clone; same owner as the source → allowed
        vm.prank(attestor);
        gate.recordCloneSource(sourceId, outsideClone, owner, owner);
        (src, ok) = gate.mergeAllowed(outsideClone);
        assertEq(src, sourceId, "backfilled");
        assertTrue(ok, "clone owner is the source owner");

        // ── owner clone through the gate, no policy consulted
        vm.prank(owner);
        gate.setCloneAuthorizer(sourceId, address(0));
        vm.prank(attestor);
        uint256 ownerClone = gate.cloneFrom(
            sourceId, owner, h, k, address(0x5EA2), bytes32(uint256(0xF00E)), owner, ""
        );
        assertEq(gate.cloneSourceOf(ownerClone), sourceId, "owner clone has lineage");
    }
}
