// test/WatermarkProtocol.integration.ts
import { expect } from "chai";
import { ethers, upgrades } from "hardhat";

describe("WatermarkProtocol end-to-end", function () {
  it("opens, accepts, commits phase one, delivers, finalizes", async function () {
    const [admin, seller, buyer, treasury, oracleSigner] = await ethers.getSigners();

    const Token = await ethers.getContractFactory("MockERC20");
    const token = await Token.deploy("MockUSD", "mUSD", admin.address, ethers.parseUnits("1000000", 6));
    await token.transfer(buyer.address, ethers.parseUnits("1000", 6));

    const Registry = await ethers.getContractFactory("WatermarkRegistryUpgradeable");
    const registry = await upgrades.deployProxy(Registry, [admin.address], { kind: "uups" });

    const License = await ethers.getContractFactory("WatermarkLicenseRegistryUpgradeable");
    const license = await upgrades.deployProxy(License, [admin.address], { kind: "uups" });

    const Verifier = await ethers.getContractFactory("AttestationVerifierMock");
    const verifier = await Verifier.deploy(admin.address);

    const Core = await ethers.getContractFactory("WatermarkProtocolCoreUpgradeable");
    const core = await upgrades.deployProxy(
      Core,
      [admin.address, await registry.getAddress(), await license.getAddress(), await verifier.getAddress(), await token.getAddress(), treasury.address, 250],
      { kind: "uups" }
    );
    await license.grantCoreRole(await core.getAddress());

    await verifier.grantRole(await verifier.SIGNER_ROLE(), oracleSigner.address);

    const measurement = ethers.id("sapphire/runtime/v1");
    await verifier.setMeasurement(measurement, true);

    await registry.connect(admin).setSellerStatus(seller.address, true, ethers.id("seller-cert"));
    const contentId = ethers.id("content-001");
    await registry.connect(seller).registerContent(
      contentId,
      ethers.parseUnits("100", 6),
      ethers.id("base-content"),
      ethers.id("descriptor-X"),
      ethers.id("policy-v1")
    );

    await token.connect(buyer).approve(await core.getAddress(), ethers.parseUnits("100", 6));
    const deadline = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 3600);

    const tx = await core.connect(buyer).openPurchase(
      contentId,
      ethers.id("buyer-ref"),
      ethers.id("buyer-output-key"),
      ethers.id("payment-spec"),
      ethers.id("request-cid"),
      deadline
    );
    const rc = await tx.wait();
    const event = rc!.logs.find((l: any) => l.fragment?.name === "PurchaseOpened");
    const purchaseId = event!.args.purchaseId;

    await core.connect(seller).acceptPurchase(purchaseId);

    const phaseOne = {
      stateCipherHash: ethers.id("state-cipher"),
      stateDigest: ethers.id("state-digest"),
      sellerTokenHash: ethers.id("seller-token"),
      buyerTokenHash: ethers.id("buyer-token"),
      txPublicKeyHash: ethers.id("tx-pk"),
      attestationHash: ethers.id("attestation-1")
    };

    const resultHash1 = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32","bytes32","bytes32","bytes32","bytes32","bytes32"],
        Object.values(phaseOne)
      )
    );

    const validUntil = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 3600);
    const digest1 = ethers.hashMessage(
      ethers.solidityPackedKeccak256(
        ["bytes32","uint256","bytes32","bytes32","bytes32","bytes32","bytes32","address","uint64"],
        [ethers.id("PHASE1"), BigInt(await ethers.provider.getNetwork().then(n => n.chainId)), purchaseId, resultHash1, measurement, ethers.id("env-1"), phaseOne.attestationHash, seller.address, validUntil]
      )
    );
    const sig1 = await oracleSigner.signMessage(ethers.getBytes(ethers.solidityPackedKeccak256(
      ["bytes32","uint256","bytes32","bytes32","bytes32","bytes32","bytes32","address","uint64"],
      [ethers.id("PHASE1"), BigInt(await ethers.provider.getNetwork().then(n => n.chainId)), purchaseId, resultHash1, measurement, ethers.id("env-1"), phaseOne.attestationHash, seller.address, validUntil]
    )));

    await core.submitPhaseOne(purchaseId, phaseOne, {
      measurement,
      envelopeHash: ethers.id("env-1"),
      attestationHash: phaseOne.attestationHash,
      worker: seller.address,
      validUntil,
      signature: sig1
    });

    await core.connect(seller).confirmDelivery(purchaseId, ethers.id("watermarked-cipher"), ethers.id("seller-phase2-cid"));

    const finalData = {
      licenseDigest: ethers.id("license-digest"),
      watermarkCommitment: ethers.id("watermark-commitment"),
      arbitrationRef: ethers.id("arbitration-ref"),
      buyerDecryptKeyHash: ethers.id("buyer-decrypt-key"),
      attestationHash: ethers.id("attestation-2")
    };

    const resultHash2 = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32","bytes32","bytes32","bytes32","bytes32"],
        Object.values(finalData)
      )
    );

    const sig2 = await oracleSigner.signMessage(ethers.getBytes(ethers.solidityPackedKeccak256(
      ["bytes32","uint256","bytes32","bytes32","bytes32","bytes32","bytes32","address","uint64"],
      [ethers.id("PHASE2"), BigInt(await ethers.provider.getNetwork().then(n => n.chainId)), purchaseId, resultHash2, measurement, ethers.id("env-2"), finalData.attestationHash, seller.address, validUntil]
    )));

    await expect(core.submitPhaseTwoFinalization(purchaseId, finalData, {
      measurement,
      envelopeHash: ethers.id("env-2"),
      attestationHash: finalData.attestationHash,
      worker: seller.address,
      validUntil,
      signature: sig2
    })).to.emit(core, "PurchaseFinalized");

    const receipt = await license.receiptOf(purchaseId);
    expect(receipt.licenseDigest).to.equal(finalData.licenseDigest);
  });
});
