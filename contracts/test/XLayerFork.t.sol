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

    // ------------------------------------------------------------------ live ShipBastion deployment state

    address constant CPU215 = 0x244fA5B479096A8f3493b3Dbb9122b7DB18D15c8; // processor #215 "ICAT-Flame Chip"
    address constant REGISTRY = 0x7F4f2f31e088F4cDBfA78e57d09baE73c5E8e420; // deployed BastionRegistry
    address constant POLICY_ROUTER = 0x11FF9976c86E4C868a803Bc9B5E1ba7749226f99; // ecosystem circuit attested FAIL
    uint256 constant BREAKER_ID = 7;

    /// Expected breaker transition from its spec: TRIPPED' = anomaly | (TRIPPED & !reset);
    /// outputs = policy6 outputs gated by !TRIPPED'.
    function _spec(uint256 st, uint256 x) internal pure returns (uint8 ns, uint8 out) {
        uint256 base = (x & 1) & ((x >> 1) & 1) & ((x >> 2) & 1) & ((x >> 5) & 1) & ((x >> 6) & 1) & (1 - ((x >> 7) & 1));
        uint256 allow6 = base & ((1 - ((x >> 4) & 1)) | ((x >> 3) & 1));
        uint256 esc6 = base & ((x >> 4) & 1) & (1 - ((x >> 3) & 1));
        uint256 n = ((x >> 8) & 1) | (st & (1 - ((x >> 9) & 1)));
        ns = uint8(n);
        out = uint8((allow6 & (1 - n)) | ((esc6 & (1 - n)) << 1));
    }

    function _beat(uint256 st, uint256 x) internal view returns (uint8 ns, uint8 out) {
        (bytes memory s, bytes memory o) =
            ITapeOutProcessor(CPU215).step(BREAKER_ID, abi.encodePacked(uint8(st)), abi.encodePacked(uint8(x & 0xff), uint8(x >> 8)));
        return (uint8(s[0]), uint8(o[0]));
    }

    function test_fork_liveBreakerLatchSemantics() public {
        if (!enabled) return;
        (uint32 nIn, uint32 nOut, uint32 nState, uint32 gates) = ITapeOutProcessor(CPU215).circuitInfo(BREAKER_ID);
        assertEq(abi.encode(nIn, nOut, nState, gates), abi.encode(uint32(10), uint32(2), uint32(1), uint32(101)));
        assertEq(sha256(ITapeOutProcessor(CPU215).netlist(BREAKER_ID)), 0x05fa50a0b4c1b0dd9b11e016011f6449d91041a3e3ea441b7cb81910c6e4dba3);
        // Multi-beat: normal -> anomaly trips -> stays latched without reset -> cosigner reset -> anomaly beats reset.
        (uint8 s, uint8 o) = _beat(0, 0x067);
        assertEq(abi.encode(s, o), abi.encode(uint8(0), uint8(1)));
        (s, o) = _beat(s, 0x167);
        assertEq(abi.encode(s, o), abi.encode(uint8(1), uint8(0)));
        (s, o) = _beat(s, 0x067);
        assertEq(abi.encode(s, o), abi.encode(uint8(1), uint8(0)));
        (s, o) = _beat(s, 0x267);
        assertEq(abi.encode(s, o), abi.encode(uint8(0), uint8(1)));
        (s, o) = _beat(s, 0x367);
        assertEq(abi.encode(s, o), abi.encode(uint8(1), uint8(0)));
        vm.expectRevert();
        ITapeOutProcessor(CPU215).eval(BREAKER_ID, hex"6700"); // sequential: eval reverts, step() is the interface
    }

    /// Exhaustive re-proof in Solidity: all 1024 inputs with TRIPPED = 0, then with TRIPPED = 1 (2048 rows).
    function test_fork_liveBreakerExhaustive_state0() public {
        if (!enabled) return;
        for (uint256 x = 0; x < 1024; x++) {
            (uint8 ns, uint8 out) = _beat(0, x);
            (uint8 ens, uint8 eout) = _spec(0, x);
            assertEq(abi.encode(ns, out), abi.encode(ens, eout));
        }
    }

    function test_fork_liveBreakerExhaustive_state1() public {
        if (!enabled) return;
        for (uint256 x = 0; x < 1024; x++) {
            (uint8 ns, uint8 out) = _beat(1, x);
            (uint8 ens, uint8 eout) = _spec(1, x);
            assertEq(abi.encode(ns, out), abi.encode(ens, eout));
        }
    }

    function test_fork_liveRegistryPopulated() public {
        if (!enabled) return;
        BastionRegistry reg = BastionRegistry(REGISTRY);
        assertGe(reg.attestationCount(), 11);
        assertEq(uint8(reg.circuitStatus(CPU215, 6)), uint8(BastionRegistry.Status.CLEARED));
        assertEq(uint8(reg.circuitStatus(CPU215, BREAKER_ID)), uint8(BastionRegistry.Status.CLEARED));
        assertEq(uint8(reg.circuitStatus(CPU0, 1)), uint8(BastionRegistry.Status.CLEARED));
        assertEq(uint8(reg.circuitStatus(CPU0, 4)), uint8(BastionRegistry.Status.CLEARED));
        // A FAIL verdict (constant output) is recorded on-chain and never cleared.
        assertEq(uint8(reg.circuitStatus(POLICY_ROUTER, 4)), uint8(BastionRegistry.Status.NOT_CLEARED));
        BastionRegistry.CircuitAttestation memory a = reg.getCircuitAttestation(CPU215, BREAKER_ID);
        assertEq(a.nState, 1);
        assertEq(a.gateCount, 101);
        assertEq(a.netlistHash, 0x05fa50a0b4c1b0dd9b11e016011f6449d91041a3e3ea441b7cb81910c6e4dba3);
        assertEq(uint8(a.verdict), uint8(BastionRegistry.Verdict.PASS));
    }
}
