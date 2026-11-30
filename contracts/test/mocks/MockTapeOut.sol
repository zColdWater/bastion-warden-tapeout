// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ITapeOutProcessor, ITapeOutFactory, IBeacon} from "../../src/interfaces/ITapeOut.sol";

/// @notice Test double of the TapeOut processor factory.
contract MockFactory is ITapeOutFactory {
    mapping(address => bool) public override isCPU;
    address[] internal cpus;
    bool public override isSealed;

    function register(address cpu, bool on) external {
        if (on && !isCPU[cpu]) cpus.push(cpu);
        isCPU[cpu] = on;
    }

    function cpuCount() external view override returns (uint256) {
        return cpus.length;
    }

    function cpuAt(uint256 i) external view override returns (address) {
        return cpus[i];
    }
}

contract MockBeacon is IBeacon {
    address public override implementation;

    constructor(address impl) {
        implementation = impl;
    }

    function upgrade(address impl) external {
        implementation = impl;
    }
}

/// @notice Test double of a TapeOut processor contract. `eval` implements TAP-02 section 4 for
/// combinational NAND netlists with section 5 LSB-first packing, and reverts on LATCH like the real contract.
contract MockProcessor is ITapeOutProcessor {
    struct C {
        bytes netlist;
        uint32 nIn;
        uint32 nOut;
        uint32 gates;
        bool latch;
    }

    mapping(uint256 => C) internal circuits;
    uint256 public override nextId = 1;
    bool public broken;

    function tapeout(bytes calldata nl, uint32 nIn, uint32 nOut) external returns (uint256 id) {
        id = nextId++;
        _store(id, nl, nIn, nOut);
    }

    /// @dev Simulates a beacon upgrade / storage change altering a stored netlist after tape-out.
    function tamper(uint256 id, bytes calldata nl) external {
        C storage c = circuits[id];
        _store(id, nl, c.nIn, c.nOut);
    }

    function setBroken(bool b) external {
        broken = b;
    }

    function _store(uint256 id, bytes calldata nl, uint32 nIn, uint32 nOut) internal {
        uint32 gates;
        bool latch;
        uint256 p;
        while (p < nl.length) {
            uint8 op = uint8(nl[p]);
            if (op == 0) p += 7;
            else if (op == 1) {
                p += 4;
                latch = true;
            } else revert("bad opcode");
            gates++;
        }
        require(p == nl.length, "truncated");
        require(nOut >= 1 && gates >= nOut, "too few signals for outputs");
        circuits[id] = C(nl, nIn, nOut, gates, latch);
    }

    function _exists(uint256 id) internal view returns (C storage c) {
        c = circuits[id];
        require(c.nOut != 0, "no circuit");
    }

    function circuitInfo(uint256 id) external view override returns (uint32, uint32, uint32, uint32) {
        C storage c = _exists(id);
        uint32 nState;
        if (c.latch) {
            bytes memory nl = c.netlist;
            for (uint256 p; p < nl.length;) {
                if (uint8(nl[p]) == 1) {
                    nState++;
                    p += 4;
                } else {
                    p += 7;
                }
            }
        }
        return (c.nIn, c.nOut, nState, c.gates);
    }

    function netlist(uint256 id) external view override returns (bytes memory) {
        return _exists(id).netlist;
    }

    function _u24(bytes memory d, uint256 p) internal pure returns (uint256) {
        return (uint256(uint8(d[p])) << 16) | (uint256(uint8(d[p + 1])) << 8) | uint256(uint8(d[p + 2]));
    }

    function eval(uint256 id, bytes calldata inputs) external view override returns (bytes memory out) {
        require(!broken, "broken");
        C storage c = _exists(id);
        require(!c.latch, "has latch: use step");
        bytes memory nl = c.netlist;
        uint256 nIn = c.nIn;
        uint256 total = 2 + nIn + c.gates;
        uint8[] memory s = new uint8[](total);
        s[1] = 1;
        for (uint256 i; i < nIn; i++) {
            uint256 byteIdx = i >> 3;
            s[2 + i] = byteIdx < inputs.length ? (uint8(inputs[byteIdx]) >> (i & 7)) & 1 : 0;
        }
        uint256 k = 2 + nIn;
        for (uint256 p; p < nl.length; p += 7) {
            uint256 a = _u24(nl, p + 1);
            uint256 b = _u24(nl, p + 4);
            require(a < k && b < k, "NAND: future signal");
            s[k] = 1 - (s[a] & s[b]);
            k++;
        }
        uint256 nOut = c.nOut;
        out = new bytes((nOut + 7) / 8);
        for (uint256 j; j < nOut; j++) {
            if (s[total - nOut + j] == 1) out[j >> 3] = bytes1(uint8(out[j >> 3]) | uint8(1 << (j & 7)));
        }
    }

    function step(uint256, bytes calldata, bytes calldata) external pure override returns (bytes memory, bytes memory) {
        revert("not implemented in mock");
    }
}

/// @notice Simple call target for guard tests.
contract Counter {
    uint256 public count;
    uint256 public received;

    function bump(uint256 by) external payable returns (uint256) {
        count += by;
        received += msg.value;
        return count;
    }

    function boom() external pure {
        revert("boom");
    }
}
