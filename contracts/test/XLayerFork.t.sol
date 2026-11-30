// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {BastionRegistry} from "../src/BastionRegistry.sol";
import {ITapeOutProcessor, ITapeOutFactory, IBeacon} from "../src/interfaces/ITapeOut.sol";

/// @notice Runs against a local fork of X Layer mainnet (no transaction is ever broadcast).
///   XLAYER_FORK=1 forge test --match-contract XLayerForkTest
/// Skipped unless XLAYER_FORK=1 so the default suite is hermetic.
contract XLayerForkTest is Test {
    address constant FACTORY = 0x1f09DAeFA827f02CBb40967cc91b259763760761;
    address constant BEACON = 0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C;
    address constant CIRCUIT_IMPL = 0x977f217887E085D298Cb3819cDAD5A0ee35F29B2;
    address constant CPU0 = 0x839bdD6fa7A66416A609A735e11DE5411B98574e; // processor #0 "OnlyTestXLayer"
    bool internal enabled;

    function setUp() public {
        enabled = vm.envOr("XLAYER_FORK", uint256(0)) == 1;
        if (enabled) vm.createSelectFork(vm.envOr("XLAYER_RPC", string("https://rpc.xlayer.tech")));
    }

    function test_fork_realTapeOutCircuitAttestation() public {
        if (!enabled) return;
        assertEq(block.chainid, 196);
        assertTrue(ITapeOutFactory(FACTORY).isCPU(CPU0));
        assertEq(IBeacon(BEACON).implementation(), CIRCUIT_IMPL);
        // Real on-chain XOR circuit #1: eval per TAP-02.
        assertEq(ITapeOutProcessor(CPU0).eval(1, hex"01"), hex"01");
        assertEq(ITapeOutProcessor(CPU0).eval(1, hex"03"), hex"00");

        address auditor = makeAddr("auditor");
        BastionRegistry reg = new BastionRegistry(ITapeOutFactory(FACTORY), IBeacon(BEACON), address(this), 30);
        reg.setAuditor(auditor, true);
        vm.prank(auditor);
        bytes32 h = reg.attestCircuit(CPU0, 1, BastionRegistry.Verdict.PASS, 0, bytes32(uint256(1)), "");
        assertEq(h, sha256(hex"00000002000003000000020000040000000300000400000005000006"));
        assertTrue(reg.isCircuitCleared(CPU0, 1));
    }
}
