// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Read interface of a TapeOut processor contract ("cpu"), as specified in TAP-02 section 6.
/// Selectors: nextId 0x61b8ce8c, circuitInfo 0x084d60f1, netlist 0x3fc4be56, eval 0x934d06ea, step 0xe8281a1a.
/// On X Layer (chainId 196) processors are beacon proxies created by the factory
/// 0x1f09DAeFA827f02CBb40967cc91b259763760761 (TAP-10 Deployments).
interface ITapeOutProcessor {
    function nextId() external view returns (uint256);
    function circuitInfo(uint256 id) external view returns (uint32 nIn, uint32 nOut, uint32 nState, uint32 gateCount);
    function netlist(uint256 id) external view returns (bytes memory);
    /// @dev Packed LSB-first outputs of one beat. Reverts "has latch: use step" when nState > 0.
    function eval(uint256 id, bytes calldata inputs) external view returns (bytes memory);
    function step(uint256 id, bytes calldata state, bytes calldata inputs)
        external
        view
        returns (bytes memory newState, bytes memory outputs);
}

/// @notice TapeOut processor factory (UUPS proxy). Lists every processor contract, append-only.
interface ITapeOutFactory {
    function isCPU(address cpu) external view returns (bool);
    function isSealed() external view returns (bool);
    function cpuCount() external view returns (uint256);
    function cpuAt(uint256 i) external view returns (address);
}

/// @notice Circuit beacon: the implementation behind every processor proxy.
interface IBeacon {
    function implementation() external view returns (address);
}
