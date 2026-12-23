// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {ReputationBadge} from "../src/ReputationBadge.sol";

/// forge script script/Deploy.s.sol --rpc-url base_sepolia --account <keystore> --broadcast --verify
contract Deploy is Script {
    function run() external returns (ReputationBadge badge) {
        address attestor = vm.envAddress("ATTESTOR_ADDRESS");
        vm.startBroadcast();
        badge = new ReputationBadge(msg.sender, attestor);
        vm.stopBroadcast();
        console.log("ReputationBadge:", address(badge));
    }
}
