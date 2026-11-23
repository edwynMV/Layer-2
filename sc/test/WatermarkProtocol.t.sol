// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "forge-std/Test.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import "../src/Interfaces.sol";
import "../src/MockERC20.sol";
import "../src/AttestationVerifierMock.sol";
import "../src/WatermarkRegistryUpgradeable.sol";
import "../src/WatermarkLicenseRegistryUpgradeable.sol";
import "../src/WatermarkProtocolCoreUpgradeable.sol";

/// Test del "negozio": un acquisto completo, i casi di errore e la misura del gas.
/// Questo contratto di test fa da amministratore, da governance e da "oracolo" (cioè il TEE simulato).
contract WatermarkProtocolTest is Test {
    // ---- attori ----
    address seller = makeAddr("seller");
    address buyer = makeAddr("buyer");
    address treasury = makeAddr("treasury");
    address stranger = makeAddr("stranger");

    // Chiave privata del "TEE simulato": firma le prove accettate dal Verifier
    uint256 constant SIGNER_PK = 0xA11CE;
    uint256 constant WRONG_PK = 0xBAD;

    // ---- contratti ----
    MockERC20 token;
    AttestationVerifierMock verifier;
    WatermarkRegistryUpgradeable registry;
    WatermarkLicenseRegistryUpgradeable license;
    WatermarkProtocolCoreUpgradeable core;

    bytes32 constant MEASUREMENT = keccak256("sapphire/runtime/v1");
    bytes32 constant CONTENT_ID = keccak256("content-001");
    uint128 constant PRICE = 100e6; // 100 token (6 decimali)

    function setUp() public {
        token = new MockERC20("MockUSD", "mUSD", address(this), 1_000_000e6);

        verifier = new AttestationVerifierMock(address(this));
        verifier.grantRole(verifier.SIGNER_ROLE(), vm.addr(SIGNER_PK));
        verifier.setMeasurement(MEASUREMENT, true);

        registry = WatermarkRegistryUpgradeable(
            address(new ERC1967Proxy(
                address(new WatermarkRegistryUpgradeable()),
                abi.encodeCall(WatermarkRegistryUpgradeable.initialize, (address(this)))
            ))
        );
        license = WatermarkLicenseRegistryUpgradeable(
            address(new ERC1967Proxy(
                address(new WatermarkLicenseRegistryUpgradeable()),
                abi.encodeCall(WatermarkLicenseRegistryUpgradeable.initialize, (address(this)))
            ))
        );
        core = WatermarkProtocolCoreUpgradeable(
            address(new ERC1967Proxy(
                address(new WatermarkProtocolCoreUpgradeable()),
                abi.encodeCall(
                    WatermarkProtocolCoreUpgradeable.initialize,
                    (address(this), address(registry), address(license), address(verifier), address(token), treasury, 250)
                )
            ))
        );
        license.grantCoreRole(address(core));

        // il venditore viene approvato e mette in vendita un contenuto
        registry.setSellerStatus(seller, true, keccak256("seller-cert"));
        vm.prank(seller);
        registry.registerContent(CONTENT_ID, PRICE, keccak256("base"), keccak256("descriptor"), keccak256("policy"));

        // il compratore riceve dei token e dà il permesso al Core di prelevarli
        token.transfer(buyer, 100_000e6);
        vm.prank(buyer);
        token.approve(address(core), type(uint256).max);
    }

    // ================= funzioni di aiuto =================

    function _sign(
        uint256 pk,
        string memory domain,
        bytes32 pid,
        bytes32 resultHash,
        IWatermarkAttestationVerifier.ExecProof memory p
    ) internal view returns (bytes memory) {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(
                abi.encode(
                    keccak256(bytes(domain)),
                    block.chainid,
                    pid,
                    resultHash,
                    p.measurement,
                    p.envelopeHash,
                    p.attestationHash,
                    p.worker,
                    p.validUntil
                )
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _open() internal returns (bytes32 pid) {
        vm.prank(buyer);
        pid = core.openPurchase(
            CONTENT_ID,
            keccak256("buyer-ref"),
            keccak256("buyer-output-key"),
            keccak256("payment-spec"),
            keccak256("request-cid"),
            uint48(block.timestamp + 1 days)
        );
    }

    function _phaseOneData() internal pure returns (WatermarkProtocolCoreUpgradeable.PhaseOneData memory d) {
        d = WatermarkProtocolCoreUpgradeable.PhaseOneData({
            stateCipherHash: keccak256("state-cipher"),
            stateDigest: keccak256("state-digest"),
            sellerTokenHash: keccak256("seller-token"),
            buyerTokenHash: keccak256("buyer-token"),
            txPublicKeyHash: keccak256("tx-pk"),
            attestationHash: keccak256("attestation-1")
        });
    }

    function _prepPhaseOne(bytes32 pid, uint256 pk)
        internal
        view
        returns (WatermarkProtocolCoreUpgradeable.PhaseOneData memory d, IWatermarkAttestationVerifier.ExecProof memory p)
    {
        d = _phaseOneData();
        bytes32 resultHash = keccak256(
            abi.encode(d.stateCipherHash, d.stateDigest, d.sellerTokenHash, d.buyerTokenHash, d.txPublicKeyHash, d.attestationHash)
        );
        p = IWatermarkAttestationVerifier.ExecProof({
            measurement: MEASUREMENT,
            envelopeHash: keccak256("env-1"),
            attestationHash: d.attestationHash,
            worker: seller,
            validUntil: uint64(block.timestamp + 1 hours),
            signature: ""
        });
        p.signature = _sign(pk, "PHASE1", pid, resultHash, p);
    }

    function _phaseOne(bytes32 pid, uint256 pk) internal {
        (WatermarkProtocolCoreUpgradeable.PhaseOneData memory d, IWatermarkAttestationVerifier.ExecProof memory p) =
            _prepPhaseOne(pid, pk);
        core.submitPhaseOne(pid, d, p);
    }

    function _finalData() internal pure returns (WatermarkProtocolCoreUpgradeable.FinalizationData memory d) {
        d = WatermarkProtocolCoreUpgradeable.FinalizationData({
            licenseDigest: keccak256("license-digest"),
            watermarkCommitment: keccak256("watermark-commitment"),
            arbitrationRef: keccak256("arbitration-ref"),
            buyerDecryptKeyHash: keccak256("buyer-decrypt-key"),
            attestationHash: keccak256("attestation-2")
        });
    }

    function _prepFinal(bytes32 pid, uint256 pk)
        internal
        view
        returns (WatermarkProtocolCoreUpgradeable.FinalizationData memory d, IWatermarkAttestationVerifier.ExecProof memory p)
    {
        d = _finalData();
        bytes32 resultHash = keccak256(
            abi.encode(d.licenseDigest, d.watermarkCommitment, d.arbitrationRef, d.buyerDecryptKeyHash, d.attestationHash)
        );
        p = IWatermarkAttestationVerifier.ExecProof({
            measurement: MEASUREMENT,
            envelopeHash: keccak256("env-2"),
            attestationHash: d.attestationHash,
            worker: seller,
            validUntil: uint64(block.timestamp + 1 hours),
            signature: ""
        });
        p.signature = _sign(pk, "PHASE2", pid, resultHash, p);
    }

    function _finalize(bytes32 pid, uint256 pk) internal {
        (WatermarkProtocolCoreUpgradeable.FinalizationData memory d, IWatermarkAttestationVerifier.ExecProof memory p) =
            _prepFinal(pid, pk);
        core.submitPhaseTwoFinalization(pid, d, p);
    }

    function _status(bytes32 pid) internal view returns (WatermarkProtocolCoreUpgradeable.Status s) {
        (, , , , , , s) = core.purchases(pid);
    }

    // ================= test funzionali =================

    /// Percorso normale: ordine -> accettazione -> fase 1 -> consegna -> fase 2 -> licenza
    function test_fullPurchaseFlow() public {
        uint256 sellerBefore = token.balanceOf(seller);
        bytes32 pid = _open();
        assertEq(token.balanceOf(address(core)), PRICE, "i soldi sono bloccati nel Core");

        vm.prank(seller);
        core.acceptPurchase(pid);
        _phaseOne(pid, SIGNER_PK);
        vm.prank(seller);
        core.confirmDelivery(pid, keccak256("watermarked-cipher"), keccak256("seller-phase2-cid"));
        _finalize(pid, SIGNER_PK);

        assertEq(uint8(_status(pid)), uint8(WatermarkProtocolCoreUpgradeable.Status.Finalized));

        uint256 fee = (uint256(PRICE) * 250) / 10_000; // 2,5%
        assertEq(token.balanceOf(treasury), fee, "commissione alla tesoreria");
        assertEq(token.balanceOf(seller) - sellerBefore, PRICE - fee, "pagamento al venditore");
        assertEq(token.balanceOf(address(core)), 0, "nessun fondo rimasto nel Core");

        (address b, address s, , bytes32 licDigest, , , , bool revoked) = license.receiptOf(pid);
        assertEq(b, buyer);
        assertEq(s, seller);
        assertEq(licDigest, _finalData().licenseDigest);
        assertFalse(revoked);
    }

    function test_refundAfterDeadline() public {
        bytes32 pid = _open();
        uint256 before_ = token.balanceOf(buyer);
        vm.warp(block.timestamp + 2 days);
        core.refundExpired(pid);
        assertEq(token.balanceOf(buyer) - before_, PRICE);
        assertEq(uint8(_status(pid)), uint8(WatermarkProtocolCoreUpgradeable.Status.Refunded));
    }

    function test_refundBeforeDeadlineReverts() public {
        bytes32 pid = _open();
        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.DeadlineNotReached.selector, pid));
        core.refundExpired(pid);
    }

    function test_onlySellerCanAccept() public {
        bytes32 pid = _open();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.UnauthorizedSeller.selector, stranger));
        core.acceptPurchase(pid);
    }

    function test_cannotSkipState() public {
        bytes32 pid = _open(); // stato: Opened, manca l'accettazione
        WatermarkProtocolCoreUpgradeable.PhaseOneData memory d = _phaseOneData();
        IWatermarkAttestationVerifier.ExecProof memory p;
        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.InvalidState.selector, pid));
        core.submitPhaseOne(pid, d, p);
    }

    function test_badSignatureRejected() public {
        bytes32 pid = _open();
        vm.prank(seller);
        core.acceptPurchase(pid);
        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.InvalidProof.selector, pid));
        _phaseOne(pid, WRONG_PK); // firmato da chi non è autorizzato
    }

    function test_expiredProofRejected() public {
        bytes32 pid = _open();
        vm.prank(seller);
        core.acceptPurchase(pid);
        WatermarkProtocolCoreUpgradeable.PhaseOneData memory d = _phaseOneData();
        bytes32 resultHash = keccak256(
            abi.encode(d.stateCipherHash, d.stateDigest, d.sellerTokenHash, d.buyerTokenHash, d.txPublicKeyHash, d.attestationHash)
        );
        IWatermarkAttestationVerifier.ExecProof memory p = IWatermarkAttestationVerifier.ExecProof({
            measurement: MEASUREMENT,
            envelopeHash: keccak256("env-1"),
            attestationHash: d.attestationHash,
            worker: seller,
            validUntil: uint64(block.timestamp + 10),
            signature: ""
        });
        p.signature = _sign(SIGNER_PK, "PHASE1", pid, resultHash, p);
        vm.warp(block.timestamp + 11); // la prova è scaduta
        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.InvalidProof.selector, pid));
        core.submitPhaseOne(pid, d, p);
    }

    /// Una volta chiuso l'acquisto, rimandare la stessa prova non deve funzionare (replay)
    function test_replayAfterFinalizeRejected() public {
        bytes32 pid = _open();
        vm.prank(seller);
        core.acceptPurchase(pid);
        _phaseOne(pid, SIGNER_PK);
        vm.prank(seller);
        core.confirmDelivery(pid, keccak256("c"), keccak256("p"));
        _finalize(pid, SIGNER_PK);

        vm.expectRevert(abi.encodeWithSelector(WatermarkProtocolCoreUpgradeable.InvalidState.selector, pid));
        _finalize(pid, SIGNER_PK);
    }

    function test_nonSellerCannotRegisterContent() public {
        vm.prank(stranger);
        vm.expectRevert(WatermarkRegistryUpgradeable.NotApprovedSeller.selector);
        registry.registerContent(keccak256("x"), 1, bytes32(0), bytes32(0), bytes32(0));
    }

    function test_onlyCoreCanRecordLicense() public {
        vm.prank(stranger);
        vm.expectRevert();
        license.recordLicense(bytes32(uint256(1)), buyer, seller, CONTENT_ID, bytes32(0), bytes32(0), bytes32(0));
    }

    function test_upgradeOnlyGovernance() public {
        address newImpl = address(new WatermarkProtocolCoreUpgradeable());

        vm.prank(stranger);
        vm.expectRevert();
        core.upgradeToAndCall(newImpl, "");

        core.upgradeToAndCall(newImpl, ""); // il test contract è governance
        assertEq(core.treasury(), treasury, "i dati restano dopo l'upgrade");
        assertEq(core.protocolFeeBps(), 250);
    }

    function test_pauseBlocksNewPurchases() public {
        core.pause();
        vm.prank(buyer);
        vm.expectRevert();
        core.openPurchase(CONTENT_ID, bytes32(0), bytes32(0), bytes32(0), bytes32(0), uint48(block.timestamp + 1 days));
    }

    // ================= misura delle prestazioni =================

    /// Gas di ogni passo, per un acquisto completo. Lancia con: forge test --match-test test_gasPerStep -vv
    function test_gasPerStep() public {
        uint256 g;
        uint256 total;

        vm.prank(buyer);
        g = gasleft();
        bytes32 pid = core.openPurchase(
            CONTENT_ID, keccak256("buyer-ref"), keccak256("buyer-output-key"), keccak256("payment-spec"),
            keccak256("request-cid"), uint48(block.timestamp + 1 days)
        );
        uint256 gOpen = g - gasleft();

        vm.prank(seller);
        g = gasleft();
        core.acceptPurchase(pid);
        uint256 gAccept = g - gasleft();

        (WatermarkProtocolCoreUpgradeable.PhaseOneData memory d1, IWatermarkAttestationVerifier.ExecProof memory p1) =
            _prepPhaseOne(pid, SIGNER_PK);
        g = gasleft();
        core.submitPhaseOne(pid, d1, p1);
        uint256 gP1 = g - gasleft();

        vm.prank(seller);
        g = gasleft();
        core.confirmDelivery(pid, keccak256("watermarked-cipher"), keccak256("seller-phase2-cid"));
        uint256 gDeliv = g - gasleft();

        (WatermarkProtocolCoreUpgradeable.FinalizationData memory d2, IWatermarkAttestationVerifier.ExecProof memory p2) =
            _prepFinal(pid, SIGNER_PK);
        g = gasleft();
        core.submitPhaseTwoFinalization(pid, d2, p2);
        uint256 gFinal = g - gasleft();

        total = gOpen + gAccept + gP1 + gDeliv + gFinal;
        console2.log("openPurchase            :", gOpen);
        console2.log("acceptPurchase          :", gAccept);
        console2.log("submitPhaseOne          :", gP1);
        console2.log("confirmDelivery         :", gDeliv);
        console2.log("submitPhaseTwo          :", gFinal);
        console2.log("TOTALE acquisto         :", total);
    }

    /// Ripete N acquisti completi e stampa la media del gas per acquisto.
    function test_benchmarkManyPurchases() public {
        uint256 n = 50;
        uint256 g = gasleft();
        for (uint256 i = 0; i < n; i++) {
            bytes32 pid = _open();
            vm.prank(seller);
            core.acceptPurchase(pid);
            _phaseOne(pid, SIGNER_PK);
            vm.prank(seller);
            core.confirmDelivery(pid, keccak256("c"), keccak256("p"));
            _finalize(pid, SIGNER_PK);
        }
        uint256 used = g - gasleft();
        console2.log("acquisti completati     :", n);
        console2.log("gas medio per acquisto  :", used / n);
    }
}
