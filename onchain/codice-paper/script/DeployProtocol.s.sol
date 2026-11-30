// script/DeployProtocol.s.sol
// forge script script/DeployProtocol.s.sol:DeployProtocol --rpc-url $RPC_URL --broadcast --verify
pragma solidity ^0.8.26;

import "forge-std/Script.sol";
import {Upgrades} from "openzeppelin-foundry-upgrades/Upgrades.sol";

contract DeployProtocol is Script {
    function run() external {
        uint256 pk = vm.envUint("DEPLOYER_PK");
        address treasury = vm.envAddress("TREASURY");

        vm.startBroadcast(pk);

        MockERC20 token = new MockERC20("MockUSD", "mUSD", msg.sender, 1_000_000e6);
        AttestationVerifierMock verifier = new AttestationVerifierMock(msg.sender);

        address registry = Upgrades.deployUUPSProxy(
            "WatermarkRegistryUpgradeable.sol:WatermarkRegistryUpgradeable",
            abi.encodeCall(WatermarkRegistryUpgradeable.initialize, (msg.sender))
        );

        address license = Upgrades.deployUUPSProxy(
            "WatermarkLicenseRegistryUpgradeable.sol:WatermarkLicenseRegistryUpgradeable",
            abi.encodeCall(WatermarkLicenseRegistryUpgradeable.initialize, (msg.sender))
        );

        address core = Upgrades.deployUUPSProxy(
            "WatermarkProtocolCoreUpgradeable.sol:WatermarkProtocolCoreUpgradeable",
            abi.encodeCall(
                WatermarkProtocolCoreUpgradeable.initialize,
                (msg.sender, registry, license, address(verifier), address(token), treasury, 250)
            )
        );

        WatermarkLicenseRegistryUpgradeable(license).grantCoreRole(core);

        vm.stopBroadcast();
    }
}
