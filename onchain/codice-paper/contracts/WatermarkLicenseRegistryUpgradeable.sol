// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

contract WatermarkLicenseRegistryUpgradeable is Initializable, AccessControlUpgradeable, UUPSUpgradeable {
    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");
    bytes32 public constant CORE_ROLE = keccak256("CORE_ROLE");

    error ZeroAddress();
    error AlreadyRecorded(bytes32 purchaseId);

    struct LicenseReceipt {
        address buyer;
        address seller;
        bytes32 contentId;
        bytes32 licenseDigest;        // final hash anchored on-chain
        bytes32 watermarkCommitment;  // commitment to watermark/fingerprint metadata
        bytes32 arbitrationRef;       // digest that seller can later use in arbitration
        uint48 finalizedAt;
        bool revoked;
    }

    mapping(bytes32 => LicenseReceipt) public receiptOf;

    event LicenseRecorded(
        bytes32 indexed purchaseId,
        address indexed buyer,
        address indexed seller,
        bytes32 contentId,
        bytes32 licenseDigest,
        bytes32 watermarkCommitment,
        bytes32 arbitrationRef
    );

    event LicenseRevoked(bytes32 indexed purchaseId);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() { _disableInitializers(); }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(GOVERNANCE_ROLE, admin);
    }

    function grantCoreRole(address core) external onlyRole(GOVERNANCE_ROLE) {
        if (core == address(0)) revert ZeroAddress();
        _grantRole(CORE_ROLE, core);
    }

    function recordLicense(
        bytes32 purchaseId,
        address buyer,
        address seller,
        bytes32 contentId,
        bytes32 licenseDigest,
        bytes32 watermarkCommitment,
        bytes32 arbitrationRef
    ) external onlyRole(CORE_ROLE) {
        if (receiptOf[purchaseId].finalizedAt != 0) revert AlreadyRecorded(purchaseId);

        receiptOf[purchaseId] = LicenseReceipt({
            buyer: buyer,
            seller: seller,
            contentId: contentId,
            licenseDigest: licenseDigest,
            watermarkCommitment: watermarkCommitment,
            arbitrationRef: arbitrationRef,
            finalizedAt: uint48(block.timestamp),
            revoked: false
        });

        emit LicenseRecorded(
            purchaseId, buyer, seller, contentId, licenseDigest, watermarkCommitment, arbitrationRef
        );
    }

    function revokeLicense(bytes32 purchaseId) external onlyRole(GOVERNANCE_ROLE) {
        receiptOf[purchaseId].revoked = true;
        emit LicenseRevoked(purchaseId);
        }

    function _authorizeUpgrade(address) internal override onlyRole(GOVERNANCE_ROLE) {}

    uint256[50] private __gap;
}
