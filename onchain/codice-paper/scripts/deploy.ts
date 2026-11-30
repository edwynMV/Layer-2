// scripts/deploy.ts
import { ethers, upgrades } from "hardhat";

async function main() {
  const [deployer, treasury] = await ethers.getSigners();

  const Token = await ethers.getContractFactory("MockERC20");
  const token = await Token.deploy("MockUSD", "mUSD", deployer.address, ethers.parseUnits("1000000", 6));
  await token.waitForDeployment();

  const Registry = await ethers.getContractFactory("WatermarkRegistryUpgradeable");
  const registry = await upgrades.deployProxy(Registry, [deployer.address], { kind: "uups" });
  await registry.waitForDeployment();

  const Lic = await ethers.getContractFactory("WatermarkLicenseRegistryUpgradeable");
  const license = await upgrades.deployProxy(Lic, [deployer.address], { kind: "uups" });
  await license.waitForDeployment();

  const Verifier = await ethers.getContractFactory("AttestationVerifierMock");
  const verifier = await Verifier.deploy(deployer.address);
  await verifier.waitForDeployment();

  const Core = await ethers.getContractFactory("WatermarkProtocolCoreUpgradeable");
  const core = await upgrades.deployProxy(
    Core,
    [
      deployer.address,
      await registry.getAddress(),
      await license.getAddress(),
      await verifier.getAddress(),
      await token.getAddress(),
      treasury.address,
      250 // 2.5%
    ],
    { kind: "uups" }
  );
  await core.waitForDeployment();

  await (await license.grantCoreRole(await core.getAddress())).wait();

  console.log({
    token: await token.getAddress(),
    registry: await registry.getAddress(),
    license: await license.getAddress(),
    verifier: await verifier.getAddress(),
    core: await core.getAddress()
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
