// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockFactory, MockBeacon, MockProcessor, Counter} from "./mocks/MockTapeOut.sol";
import {BastionRegistry} from "../src/BastionRegistry.sol";
import {BastionGuard} from "../src/BastionGuard.sol";
import {ITapeOutProcessor, ITapeOutFactory, IBeacon} from "../src/interfaces/ITapeOut.sol";

abstract contract BaseTest is Test {
    /// @dev Output of server/src/compiler.js for BASTION_POLICY (shipbastion-agent-guard-v1).
    ///      server/test/hash_compiler.test.js and this file pin the same bytes: one netlist, two languages.
    bytes internal constant POLICY_NETLIST = hex"000000020000030000000a00000a0000000400000b0000000c00000c0000000700000d0000000e00000e0000000800000f00000010000010000000090000090000001100001200000013000013000000060000060000001500001500000005000005000000160000170000001400001800000019000019000000060000140000001b00001b0000001700001c0000001d00001d0000001a00001a0000001e00001e0000001f00001f00000020000020";
    /// @dev Live X Layer circuit OnlyTestXLayer#1 (XOR, 4 NAND), processor 0x839bdd6fa7a66416a609a735e11de5411b98574e.
    bytes internal constant XOR_NETLIST = hex"00000002000003000000020000040000000300000400000005000006";

    MockFactory internal factory;
    MockBeacon internal beacon;
    MockProcessor internal cpu;
    BastionRegistry internal registry;
    address internal owner = makeAddr("owner");
    address internal auditor = makeAddr("auditor");
    address internal implA = makeAddr("circuitImplementation");

    function setUpRegistry() internal {
        factory = new MockFactory();
        beacon = new MockBeacon(implA);
        cpu = new MockProcessor();
        factory.register(address(cpu), true);
        registry = new BastionRegistry(ITapeOutFactory(address(factory)), IBeacon(address(beacon)), owner, 30);
        vm.prank(owner);
        registry.setAuditor(auditor, true);
    }
}
