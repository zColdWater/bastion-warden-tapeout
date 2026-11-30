// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BaseTest} from "./Base.t.sol";
import {BastionRegistry} from "../src/BastionRegistry.sol";
import {MockProcessor, Counter} from "./mocks/MockTapeOut.sol";
import {ITapeOutFactory, IBeacon} from "../src/interfaces/ITapeOut.sol";

contract BastionRegistryTest is BaseTest {
    uint256 internal xorId;

    function setUp() public {
        setUpRegistry();
        xorId = cpu.tapeout(XOR_NETLIST, 2, 1);
    }

    function _attest(BastionRegistry.Verdict v, uint8 risk) internal returns (bytes32) {
        vm.prank(auditor);
        return registry.attestCircuit(address(cpu), xorId, v, risk, keccak256("report"), "ipfs://report");
    }

    function test_attestBindsNetlistShapeAndImplementation() public {
        bytes32 h = _attest(BastionRegistry.Verdict.PASS, 0);
        assertEq(h, sha256(XOR_NETLIST));
        BastionRegistry.CircuitAttestation memory a = registry.getCircuitAttestation(address(cpu), xorId);
        assertEq(a.netlistHash, sha256(XOR_NETLIST));
        assertEq(a.implementation, implA);
        assertEq(a.nIn, 2);
        assertEq(a.nOut, 1);
        assertEq(a.gateCount, 4);
        assertEq(a.auditor, auditor);
        assertEq(registry.attestationCount(), 1);
        assertTrue(registry.isCircuitCleared(address(cpu), xorId));
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.CLEARED));
    }

    function test_onlyAuditorCanAttest() public {
        vm.expectRevert(BastionRegistry.NotAuditor.selector);
        registry.attestCircuit(address(cpu), xorId, BastionRegistry.Verdict.PASS, 0, bytes32(0), "");
    }

    function test_rejectsUnregisteredProcessor() public {
        MockProcessor rogue = new MockProcessor();
        rogue.tapeout(XOR_NETLIST, 2, 1);
        vm.prank(auditor);
        vm.expectRevert(abi.encodeWithSelector(BastionRegistry.UnregisteredProcessor.selector, address(rogue)));
        registry.attestCircuit(address(rogue), 1, BastionRegistry.Verdict.PASS, 0, bytes32(0), "");
    }

    function test_rejectsInvalidVerdictAndRisk() public {
        vm.startPrank(auditor);
        vm.expectRevert(BastionRegistry.InvalidVerdict.selector);
        registry.attestCircuit(address(cpu), xorId, BastionRegistry.Verdict.NONE, 0, bytes32(0), "");
        vm.expectRevert(BastionRegistry.InvalidRisk.selector);
        registry.attestCircuit(address(cpu), xorId, BastionRegistry.Verdict.PASS, 101, bytes32(0), "");
        vm.stopPrank();
    }

    function test_missingCircuitReverts() public {
        vm.prank(auditor);
        vm.expectRevert(bytes("no circuit"));
        registry.attestCircuit(address(cpu), 99, BastionRegistry.Verdict.PASS, 0, bytes32(0), "");
    }

    function test_netlistDriftRevokesClearance() public {
        _attest(BastionRegistry.Verdict.PASS, 0);
        cpu.tamper(xorId, hex"00000002000003000000020000040000000300000400000004000006");
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.NETLIST_DRIFT));
        assertFalse(registry.isCircuitCleared(address(cpu), xorId));
    }

    function test_beaconUpgradeRevokesClearance() public {
        _attest(BastionRegistry.Verdict.PASS, 0);
        beacon.upgrade(makeAddr("newImplementation"));
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.IMPLEMENTATION_DRIFT));
    }

    function test_deregisteredProcessor() public {
        _attest(BastionRegistry.Verdict.PASS, 0);
        factory.register(address(cpu), false);
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.UNREGISTERED));
    }

    function test_failVerdictAndRiskThreshold() public {
        _attest(BastionRegistry.Verdict.FAIL, 0);
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.NOT_CLEARED));
        _attest(BastionRegistry.Verdict.WARN, 31);
        assertFalse(registry.isCircuitCleared(address(cpu), xorId));
        vm.prank(owner);
        registry.setMaxRisk(40);
        assertTrue(registry.isCircuitCleared(address(cpu), xorId));
    }

    function test_revocation() public {
        _attest(BastionRegistry.Verdict.PASS, 0);
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(BastionRegistry.NotAuditor.selector);
        registry.revokeCircuit(address(cpu), xorId);
        vm.prank(owner);
        registry.revokeCircuit(address(cpu), xorId);
        assertEq(uint8(registry.circuitStatus(address(cpu), xorId)), uint8(BastionRegistry.Status.REVOKED));
        vm.expectRevert(BastionRegistry.NoAttestation.selector);
        registry.revokeCircuit(address(cpu), 42);
    }

    function test_noneStatus() public view {
        assertEq(uint8(registry.circuitStatus(address(cpu), 7)), uint8(BastionRegistry.Status.NONE));
    }

    function test_contractAttestationBoundToCodehash() public {
        Counter c = new Counter();
        vm.prank(auditor);
        registry.attestContract(address(c), BastionRegistry.Verdict.PASS, 5, keccak256("r"), "");
        assertTrue(registry.isContractCleared(address(c)));
        vm.etch(address(c), address(registry).code); // code changes -> clearance lapses
        assertFalse(registry.isContractCleared(address(c)));
    }

    function test_contractAttestationRejectsEOAAndRevokes() public {
        address eoa = makeAddr("eoa");
        vm.prank(auditor);
        vm.expectRevert(abi.encodeWithSelector(BastionRegistry.NoCode.selector, eoa));
        registry.attestContract(eoa, BastionRegistry.Verdict.PASS, 0, bytes32(0), "");
        Counter c = new Counter();
        vm.startPrank(auditor);
        registry.attestContract(address(c), BastionRegistry.Verdict.PASS, 0, bytes32(0), "");
        registry.revokeContract(address(c));
        vm.stopPrank();
        assertFalse(registry.isContractCleared(address(c)));
    }

    function test_ownershipTwoStep() public {
        address next = makeAddr("next");
        vm.prank(owner);
        registry.transferOwnership(next);
        vm.expectRevert(BastionRegistry.NotPendingOwner.selector);
        registry.acceptOwnership();
        vm.prank(next);
        registry.acceptOwnership();
        assertEq(registry.owner(), next);
        vm.prank(owner);
        vm.expectRevert(BastionRegistry.NotOwner.selector);
        registry.setMaxRisk(1);
    }

    function test_constructorValidation() public {
        vm.expectRevert(BastionRegistry.ZeroAddress.selector);
        new BastionRegistry(ITapeOutFactory(address(0)), IBeacon(address(beacon)), owner, 30);
        vm.expectRevert(BastionRegistry.InvalidRisk.selector);
        new BastionRegistry(ITapeOutFactory(address(factory)), IBeacon(address(beacon)), owner, 101);
    }

    function test_mockEvalMatchesTap02Xor() public view {
        assertEq(cpu.eval(xorId, hex"00"), hex"00");
        assertEq(cpu.eval(xorId, hex"01"), hex"01");
        assertEq(cpu.eval(xorId, hex"02"), hex"01");
        assertEq(cpu.eval(xorId, hex"03"), hex"00");
        assertEq(cpu.eval(xorId, hex""), hex"00"); // lenient read: missing bytes are zero
    }
}
