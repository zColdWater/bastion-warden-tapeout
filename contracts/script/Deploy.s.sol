// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {BastionRegistry} from "../src/BastionRegistry.sol";
import {BastionGuard} from "../src/BastionGuard.sol";
import {ITapeOutProcessor, ITapeOutFactory, IBeacon} from "../src/interfaces/ITapeOut.sol";

/// @notice Deploys BastionRegistry (and optionally BastionGuard) to X Layer mainnet (chainId 196).
///
/// Dry run (simulates on a fork, sends nothing):
///   forge script script/Deploy.s.sol --rpc-url xlayer
/// Broadcast (run manually by the deployer, after review):
///   forge script script/Deploy.s.sol --rpc-url xlayer --broadcast --private-key $DEPLOYER_KEY
///
/// Env: OWNER (default: msg.sender), AUDITOR (default: OWNER), MAX_RISK (default 30)
///      POLICY_CPU + POLICY_ID to also deploy a guard; AGENT, COSIGNER, PER_TX_CAP, DAILY_CAP, HIGH_VALUE (wei)
contract Deploy is Script {
    address constant FACTORY = 0x1f09DAeFA827f02CBb40967cc91b259763760761; // TAP-10, X Layer
    address constant BEACON = 0xf70d1ed4f62CF3780157B0b421b7E2F45bD0991C; // TAP-10, X Layer

    function run() external {
        require(block.chainid == 196, "not X Layer mainnet (196)");
        require(ITapeOutFactory(FACTORY).cpuCount() > 0, "TapeOut factory not found");
        address owner = vm.envOr("OWNER", msg.sender);
        address auditor = vm.envOr("AUDITOR", owner);
        uint8 maxRisk = uint8(vm.envOr("MAX_RISK", uint256(30)));
        address policyCpu = vm.envOr("POLICY_CPU", address(0));

        vm.startBroadcast();
        BastionRegistry registry = new BastionRegistry(ITapeOutFactory(FACTORY), IBeacon(BEACON), msg.sender, maxRisk);
        registry.setAuditor(auditor, true);
        BastionGuard guard;
        if (policyCpu != address(0)) {
            guard = new BastionGuard(
                registry,
                ITapeOutProcessor(policyCpu),
                vm.envUint("POLICY_ID"),
                owner,
                vm.envOr("AGENT", address(0)),
                vm.envOr("COSIGNER", owner),
                vm.envOr("PER_TX_CAP", uint256(0.05 ether)),
                vm.envOr("DAILY_CAP", uint256(0.2 ether)),
                vm.envOr("HIGH_VALUE", uint256(0.02 ether))
            );
        }
        if (owner != msg.sender) registry.transferOwnership(owner);
        vm.stopBroadcast();

        console2.log("BastionRegistry", address(registry));
        console2.log("BastionGuard", address(guard));
        console2.log("TapeOut processors on X Layer", ITapeOutFactory(FACTORY).cpuCount());
    }
}
