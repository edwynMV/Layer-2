// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "./Interfaces.sol";
import "./WatermarkLicenseRegistryUpgradeable.sol";

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract WatermarkProtocolCoreUpgradeable is
    Initializable,
    AccessControlUpgradeable,
    UUPSUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable
{
    using SafeERC20 for IERC20;

    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");
    bytes32 public constant ORACLE_ROLE = keccak256("ORACLE_ROLE");

    error ZeroAddress();
    error InvalidState(bytes32 purchaseId);
    error InactiveContent(bytes32 contentId);
    error UnauthorizedSeller(address caller);
    error InvalidProof(bytes32 purchaseId);
    error DeadlineTooShort();
    error DeadlineNotReached(bytes32 purchaseId);
    error ManualDisputeRequired(bytes32 purchaseId);

    enum Status {
        None,
        Opened,
        Accepted,
        PhaseOneCommitted,
        Delivered,
        Finalized,
        Refunded,
        Aborted
    }

    struct Purchase {
        address buyer;
        address seller;
        bytes32 contentId;
        uint128 price;
        uint48 openedAt;
        uint48 deadline;
        Status status;
    }

    struct OpenMeta {
        bytes32 buyerRefHash;         // anonymous cert / cert ref / payment ref hash
        bytes32 buyerOutputKeyHash;   // buyer session key commitment
        bytes32 paymentSpecHash;      // payment specification / pricing hash
        bytes32 requestPointerHash;   // IPFS/Arweave/CID hash for encrypted request blob
    }

    struct PhaseOneData {
        bytes32 stateCipherHash;      // hash of encrypted state token
        bytes32 stateDigest;          // digest/summary published on-chain
        bytes32 sellerTokenHash;      // encrypted token for seller
        bytes32 buyerTokenHash;       // encrypted token for buyer
        bytes32 txPublicKeyHash;      // ephemeral public key created in phase one
        bytes32 attestationHash;      // quote / report hash
    }

    struct DeliveryData {
        bytes32 watermarkedCipherHash; // delivered encrypted personalized copy
        bytes32 sellerPointerHash;     // encrypted seller-side phase-two blob hash
        uint48 deliveredAt;
    }

    struct FinalizationData {
        bytes32 licenseDigest;         // final purchase license digest
        bytes32 watermarkCommitment;   // commitment to watermark/fingerprint metadata
        bytes32 arbitrationRef;        // seller-side lookup reference
        bytes32 buyerDecryptKeyHash;   // key material commitment for buyer
        bytes32 attestationHash;       // phase-two attestation hash
    }

    IERC20 public paymentToken;
    IWatermarkRegistry public registry;
    WatermarkLicenseRegistryUpgradeable public licenseRegistry;
    IWatermarkAttestationVerifier public verifier;
    address public treasury;
    uint16 public protocolFeeBps;

    mapping(bytes32 => Purchase) public purchases;
    mapping(bytes32 => OpenMeta) public openMetaOf;
    mapping(bytes32 => PhaseOneData) public phaseOneOf;
    mapping(bytes32 => DeliveryData) public deliveryOf;
    mapping(bytes32 => FinalizationData) public finalizationOf;
    mapping(address => uint64) public buyerNonces;

    event PurchaseOpened(
        bytes32 indexed purchaseId,
        bytes32 indexed contentId,
        address indexed buyer,
        address seller,
        uint128 price,
        uint48 deadline,
        bytes32 requestPointerHash
    );
    event PurchaseAccepted(bytes32 indexed purchaseId, address indexed seller);
    event PhaseOneCommitted(
        bytes32 indexed purchaseId,
        bytes32 indexed stateDigest,
        bytes32 stateCipherHash,
        bytes32 sellerTokenHash,
        bytes32 buyerTokenHash,
        bytes32 txPublicKeyHash,
        bytes32 attestationHash
    );
    event DeliveryConfirmed(
        bytes32 indexed purchaseId,
        bytes32 watermarkedCipherHash,
        bytes32 sellerPointerHash
    );
    event PurchaseFinalized(
        bytes32 indexed purchaseId,
        bytes32 indexed licenseDigest,
        bytes32 watermarkCommitment,
        bytes32 arbitrationRef,
        bytes32 buyerDecryptKeyHash
    );
    event PurchaseRefunded(bytes32 indexed purchaseId, address indexed buyer, uint128 price);
    event PurchaseAborted(bytes32 indexed purchaseId, string reason);
    event TreasuryChanged(address indexed treasury, uint16 feeBps);
    event DependenciesChanged(address indexed registry, address indexed verifier, address indexed licenseRegistry);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() { _disableInitializers(); }

    function initialize(
        address admin,
        address registry_,
        address licenseRegistry_,
        address verifier_,
        address paymentToken_,
        address treasury_,
        uint16 protocolFeeBps_
    ) external initializer {
        if (
            admin == address(0) ||
            registry_ == address(0) ||
            licenseRegistry_ == address(0) ||
            verifier_ == address(0) ||
            paymentToken_ == address(0) ||
            treasury_ == address(0)
        ) revert ZeroAddress();

        __AccessControl_init();
        __UUPSUpgradeable_init();
        __Pausable_init();
        __ReentrancyGuard_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(GOVERNANCE_ROLE, admin);
        _grantRole(ORACLE_ROLE, admin);

        registry = IWatermarkRegistry(registry_);
        licenseRegistry = WatermarkLicenseRegistryUpgradeable(licenseRegistry_);
        verifier = IWatermarkAttestationVerifier(verifier_);
        paymentToken = IERC20(paymentToken_);
        treasury = treasury_;
        protocolFeeBps = protocolFeeBps_;

        emit DependenciesChanged(registry_, verifier_, licenseRegistry_);
        emit TreasuryChanged(treasury_, protocolFeeBps_);
    }

    function openPurchase(
        bytes32 contentId,
        bytes32 buyerRefHash,
        bytes32 buyerOutputKeyHash,
        bytes32 paymentSpecHash,
        bytes32 requestPointerHash,
        uint48 deadline
    ) external whenNotPaused nonReentrant returns (bytes32 purchaseId) {
        if (deadline <= block.timestamp + 5 minutes) revert DeadlineTooShort();

        IWatermarkRegistry.ContentView memory c = registry.content(contentId);
        if (!c.active || c.seller == address(0)) revert InactiveContent(contentId);

        paymentToken.safeTransferFrom(msg.sender, address(this), c.price);

        uint64 nonce = ++buyerNonces[msg.sender];
        purchaseId = keccak256(
            abi.encode(msg.sender, contentId, buyerRefHash, nonce, block.chainid)
        );

        purchases[purchaseId] = Purchase({
            buyer: msg.sender,
            seller: c.seller,
            contentId: contentId,
            price: c.price,
            openedAt: uint48(block.timestamp),
            deadline: deadline,
            status: Status.Opened
        });

        openMetaOf[purchaseId] = OpenMeta({
            buyerRefHash: buyerRefHash,
            buyerOutputKeyHash: buyerOutputKeyHash,
            paymentSpecHash: paymentSpecHash,
            requestPointerHash: requestPointerHash
        });

        emit PurchaseOpened(purchaseId, contentId, msg.sender, c.seller, c.price, deadline, requestPointerHash);
    }

    function acceptPurchase(bytes32 purchaseId) external whenNotPaused {
        Purchase storage p = purchases[purchaseId];
        if (p.status != Status.Opened) revert InvalidState(purchaseId);
        if (msg.sender != p.seller) revert UnauthorizedSeller(msg.sender);

        p.status = Status.Accepted;
        emit PurchaseAccepted(purchaseId, msg.sender);
    }

    function submitPhaseOne(
        bytes32 purchaseId,
        PhaseOneData calldata data,
        IWatermarkAttestationVerifier.ExecProof calldata proof
    ) external whenNotPaused onlyRole(ORACLE_ROLE) {
        Purchase storage p = purchases[purchaseId];
        if (p.status != Status.Accepted) revert InvalidState(purchaseId);

        bytes32 resultHash = keccak256(
            abi.encode(
                data.stateCipherHash,
                data.stateDigest,
                data.sellerTokenHash,
                data.buyerTokenHash,
                data.txPublicKeyHash,
                data.attestationHash
            )
        );

        if (!verifier.verifyPhaseOne(purchaseId, resultHash, proof)) revert InvalidProof(purchaseId);

        phaseOneOf[purchaseId] = data;
        p.status = Status.PhaseOneCommitted;

        emit PhaseOneCommitted(
            purchaseId,
            data.stateDigest,
            data.stateCipherHash,
            data.sellerTokenHash,
            data.buyerTokenHash,
            data.txPublicKeyHash,
            data.attestationHash
        );
    }

    function confirmDelivery(
        bytes32 purchaseId,
        bytes32 watermarkedCipherHash,
        bytes32 sellerPointerHash
    ) external whenNotPaused {
        Purchase storage p = purchases[purchaseId];
        if (p.status != Status.PhaseOneCommitted) revert InvalidState(purchaseId);
        if (msg.sender != p.seller) revert UnauthorizedSeller(msg.sender);

        deliveryOf[purchaseId] = DeliveryData({
            watermarkedCipherHash: watermarkedCipherHash,
            sellerPointerHash: sellerPointerHash,
            deliveredAt: uint48(block.timestamp)
        });

        p.status = Status.Delivered;
        emit DeliveryConfirmed(purchaseId, watermarkedCipherHash, sellerPointerHash);
    }

    function submitPhaseTwoFinalization(
        bytes32 purchaseId,
        FinalizationData calldata data,
        IWatermarkAttestationVerifier.ExecProof calldata proof
    ) external whenNotPaused nonReentrant onlyRole(ORACLE_ROLE) {
        Purchase storage p = purchases[purchaseId];
        if (p.status != Status.Delivered) revert InvalidState(purchaseId);

        bytes32 resultHash = keccak256(
            abi.encode(
                data.licenseDigest,
                data.watermarkCommitment,
                data.arbitrationRef,
                data.buyerDecryptKeyHash,
                data.attestationHash
            )
        );

        if (!verifier.verifyPhaseTwo(purchaseId, resultHash, proof)) revert InvalidProof(purchaseId);

        finalizationOf[purchaseId] = data;
        p.status = Status.Finalized;

        uint256 fee = (uint256(p.price) * protocolFeeBps) / 10_000;
        uint256 sellerAmount = uint256(p.price) - fee;

        paymentToken.safeTransfer(p.seller, sellerAmount);
        if (fee != 0) paymentToken.safeTransfer(treasury, fee);

        licenseRegistry.recordLicense(
            purchaseId,
            p.buyer,
            p.seller,
            p.contentId,
            data.licenseDigest,
            data.watermarkCommitment,
            data.arbitrationRef
        );

        emit PurchaseFinalized(
            purchaseId,
            data.licenseDigest,
            data.watermarkCommitment,
            data.arbitrationRef,
            data.buyerDecryptKeyHash
        );
    }

    /// @notice Safe automatic refund only before delivery.
    function refundExpired(bytes32 purchaseId) external nonReentrant {
        Purchase storage p = purchases[purchaseId];
        if (p.status != Status.Opened && p.status != Status.Accepted && p.status != Status.PhaseOneCommitted) {
            revert InvalidState(purchaseId);
        }
        if (block.timestamp <= p.deadline) revert DeadlineNotReached(purchaseId);

        p.status = Status.Refunded;
        paymentToken.safeTransfer(p.buyer, p.price);
        emit PurchaseRefunded(purchaseId, p.buyer, p.price);
    }

    /// @notice Governance-only abort path for abnormal situations after delivery.
    function governanceAbort(bytes32 purchaseId, bool refundBuyer, string calldata reason)
        external
        nonReentrant
        onlyRole(GOVERNANCE_ROLE)
    {
        Purchase storage p = purchases[purchaseId];
        if (p.status == Status.Finalized || p.status == Status.Refunded || p.status == Status.Aborted) {
            revert InvalidState(purchaseId);
        }

        if (p.status == Status.Delivered && refundBuyer) {
            // use governance only; do not automate post-delivery disputes
            paymentToken.safeTransfer(p.buyer, p.price);
        } else if (p.status == Status.Delivered && !refundBuyer) {
            paymentToken.safeTransfer(p.seller, p.price);
        } else if (refundBuyer) {
            paymentToken.safeTransfer(p.buyer, p.price);
        }

        p.status = Status.Aborted;
        emit PurchaseAborted(purchaseId, reason);
    }

    function setTreasury(address treasury_, uint16 feeBps) external onlyRole(GOVERNANCE_ROLE) {
        if (treasury_ == address(0)) revert ZeroAddress();
        treasury = treasury_;
        protocolFeeBps = feeBps;
        emit TreasuryChanged(treasury_, feeBps);
    }

    function setDependencies(
        address registry_,
        address verifier_,
        address licenseRegistry_
    ) external onlyRole(GOVERNANCE_ROLE) {
        if (registry_ == address(0) || verifier_ == address(0) || licenseRegistry_ == address(0)) revert ZeroAddress();
        registry = IWatermarkRegistry(registry_);
        verifier = IWatermarkAttestationVerifier(verifier_);
        licenseRegistry = WatermarkLicenseRegistryUpgradeable(licenseRegistry_);
        emit DependenciesChanged(registry_, verifier_, licenseRegistry_);
    }

    function pause() external onlyRole(GOVERNANCE_ROLE) { _pause(); }
    function unpause() external onlyRole(GOVERNANCE_ROLE) { _unpause(); }

    function _authorizeUpgrade(address) internal override onlyRole(GOVERNANCE_ROLE) {}

    uint256[50] private __gap;
}
