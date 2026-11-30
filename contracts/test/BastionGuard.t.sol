// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BaseTest} from "./Base.t.sol";
import {BastionRegistry} from "../src/BastionRegistry.sol";
import {BastionGuard} from "../src/BastionGuard.sol";
import {Counter} from "./mocks/MockTapeOut.sol";
import {ITapeOutProcessor} from "../src/interfaces/ITapeOut.sol";

contract BastionGuardTest is BaseTest {
    BastionGuard internal guard;
    Counter internal target;
    uint256 internal policyId;
    address internal agent = makeAddr("agent");
    address internal cosigner = makeAddr("cosigner");
    bytes internal callData;

    function setUp() public {
        setUpRegistry();
        policyId = cpu.tapeout(POLICY_NETLIST, 8, 2);
        target = new Counter();
        callData = abi.encodeCall(Counter.bump, (1));
        vm.startPrank(auditor);
        registry.attestCircuit(address(cpu), policyId, BastionRegistry.Verdict.PASS, 0, keccak256("policy report"), "");
        registry.attestContract(address(target), BastionRegistry.Verdict.PASS, 10, keccak256("target report"), "");
        vm.stopPrank();
        guard = new BastionGuard(registry, ITapeOutProcessor(address(cpu)), policyId, owner, agent, cosigner, 1 ether, 3 ether, 0.5 ether);
        vm.startPrank(owner);
        guard.setAllowlist(address(target), true);
        guard.setSelector(Counter.bump.selector, true);
        vm.stopPrank();
        vm.deal(address(guard), 10 ether);
    }

    function _exec(uint256 value) internal returns (bool ok) {
        vm.prank(agent);
        (ok,) = guard.execute(address(target), value, callData);
    }

    /// @dev Exhaustive: the TapeOut circuit (evaluated by the processor) equals the declared policy for all 256 inputs.
    function test_policyCircuitTruthTable() public view {
        for (uint256 v; v < 256; v++) {
            bytes memory out = cpu.eval(policyId, abi.encodePacked(bytes1(uint8(v))));
            bool allowlisted = v & 1 != 0;
            bool txCap = v & 2 != 0;
            bool dayCap = v & 4 != 0;
            bool cosign = v & 8 != 0;
            bool high = v & 16 != 0;
            bool audited = v & 32 != 0;
            bool sel = v & 64 != 0;
            bool paused = v & 128 != 0;
            bool base = allowlisted && txCap && dayCap && audited && sel && !paused;
            bool allow = base && (!high || cosign);
            bool escalate = base && high && !cosign;
            assertEq(uint8(out[0]) & 1 == 1, allow);
            assertEq(uint8(out[0]) & 2 == 2, escalate);
        }
    }

    function test_allowExecutesAndAccounts() public {
        (bytes1 inputs, bytes1 outputs, bool allowed,, uint8 status) = guard.preview(address(target), 0.1 ether, callData);
        assertEq(inputs, bytes1(0x67));
        assertEq(outputs, bytes1(0x01));
        assertTrue(allowed);
        assertEq(status, uint8(BastionRegistry.Status.CLEARED));
        assertTrue(_exec(0.1 ether));
        assertEq(target.count(), 1);
        assertEq(target.received(), 0.1 ether);
        assertEq(guard.spentToday(), 0.1 ether);
        assertEq(guard.nonce(), 1);
    }

    function test_highValueEscalatesUntilCosigned() public {
        assertFalse(_exec(0.8 ether));
        assertEq(target.count(), 0);
        (, bytes1 out,, bool esc,) = guard.preview(address(target), 0.8 ether, callData);
        assertEq(out, bytes1(0x02));
        assertTrue(esc);
        bytes32 h = guard.actionHash(address(target), 0.8 ether, callData, guard.nonce());
        vm.prank(makeAddr("mallory"));
        vm.expectRevert(BastionGuard.NotCosigner.selector);
        guard.cosign(h);
        vm.prank(cosigner);
        guard.cosign(h);
        assertTrue(_exec(0.8 ether));
        assertEq(target.count(), 1);
        assertFalse(guard.cosigned(h)); // consumed
    }

    function test_denials() public {
        assertFalse(_exec(1.5 ether)); // per-tx cap
        vm.prank(owner);
        guard.setPaused(true);
        assertFalse(_exec(0.1 ether));
        vm.prank(owner);
        guard.setPaused(false);
        vm.prank(owner);
        guard.setSelector(Counter.bump.selector, false);
        assertFalse(_exec(0.1 ether));
        assertEq(target.count(), 0);
    }

    function test_dailyCapResetsNextDay() public {
        vm.prank(owner);
        guard.setLimits(1 ether, 1 ether, 5 ether);
        assertTrue(_exec(0.6 ether));
        assertFalse(_exec(0.6 ether));
        vm.warp(block.timestamp + 1 days);
        assertTrue(_exec(0.6 ether));
    }

    function test_unauditedOrChangedTargetDenied() public {
        Counter other = new Counter();
        vm.prank(owner);
        guard.setAllowlist(address(other), true);
        vm.prank(agent);
        (bool ok,) = guard.execute(address(other), 0, callData);
        assertFalse(ok);
        vm.etch(address(target), address(registry).code); // audited target's code changed after attestation
        assertFalse(_exec(0));
    }

    function test_policyDriftBlocksAgent() public {
        cpu.tamper(policyId, XOR_NETLIST);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(BastionGuard.PolicyNotCleared.selector, uint8(BastionRegistry.Status.NETLIST_DRIFT)));
        guard.execute(address(target), 0, callData);
    }

    function test_beaconUpgradeBlocksAgent() public {
        beacon.upgrade(makeAddr("evilImpl"));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(BastionGuard.PolicyNotCleared.selector, uint8(BastionRegistry.Status.IMPLEMENTATION_DRIFT)));
        guard.execute(address(target), 0, callData);
    }

    function test_evalFailureFailsClosed() public {
        cpu.setBroken(true);
        vm.prank(agent);
        vm.expectRevert(BastionGuard.PolicyEvalFailed.selector);
        guard.execute(address(target), 0, callData);
    }

    function test_unattestedPolicyRejected() public {
        uint256 other = cpu.tapeout(POLICY_NETLIST, 8, 2);
        vm.prank(owner);
        guard.setPolicy(ITapeOutProcessor(address(cpu)), other);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(BastionGuard.PolicyNotCleared.selector, uint8(BastionRegistry.Status.NONE)));
        guard.execute(address(target), 0, callData);
    }

    function test_onlyAgentAndOwner() public {
        vm.expectRevert(BastionGuard.NotAgent.selector);
        guard.execute(address(target), 0, callData);
        vm.expectRevert(BastionGuard.NotOwner.selector);
        guard.setPaused(true);
        vm.expectRevert(BastionGuard.NotOwner.selector);
        guard.ownerCall(owner, 1, "");
    }

    function test_targetRevertBubbles() public {
        vm.prank(owner);
        guard.setSelector(Counter.boom.selector, true);
        vm.prank(agent);
        vm.expectRevert();
        guard.execute(address(target), 0, abi.encodeCall(Counter.boom, ()));
        assertEq(guard.nonce(), 0); // reverted atomically
    }

    function test_ownerCanAlwaysWithdraw() public {
        uint256 before = owner.balance;
        vm.prank(owner);
        guard.ownerCall(owner, 1 ether, "");
        assertEq(owner.balance, before + 1 ether);
    }

    function testFuzz_neverExceedsCaps(uint96 a, uint96 b, uint96 c) public {
        uint256[3] memory vals = [uint256(a) % 2 ether, uint256(b) % 2 ether, uint256(c) % 2 ether];
        for (uint256 i; i < 3; i++) {
            _exec(vals[i]);
        }
        assertLe(guard.spentToday(), guard.dailyCap());
        assertLe(target.received(), 3 ether);
    }
}
