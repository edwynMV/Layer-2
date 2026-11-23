// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "./Interfaces.sol";

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

contract WatermarkRegistryUpgradeable is Initializable, AccessControlUpgradeable, UUPSUpgradeable, IWatermarkRegistry {
    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");
    bytes32 public constant SELLER_MANAGER_ROLE = keccak256("SELLER_MANAGER_ROLE");

    error ZeroAddress();
    error NotApprovedSeller();
    error ContentAlreadyExists(bytes32 contentId);
    error ContentNotFound(bytes32 contentId);

    struct SellerInfo {
        bool approved;
        uint48 approvedAt;
        bytes32 sellerRefHash;    // KYC/credential/anonymous cert hash
    }

    struct ContentData {
        address seller;
        uint128 price;            // packed with active in same slot at compile time
        bool active;
        bytes32 baseContentHash;  // hash of original asset or encrypted master asset
        bytes32 descriptorHash;   // logical descriptor of X in the paper
        bytes32 policyHash;       // pricing / TEE policy / watermark policy / attestation policy
    }

    mapping(address => SellerInfo) private _sellerInfo;
    mapping(bytes32 => ContentData) private _content;

    event SellerStatusChanged(address indexed seller, bool approved, bytes32 sellerRefHash);
    event ContentRegistered(
        bytes32 indexed contentId,
        address indexed seller,
        uint128 price,
        bytes32 baseContentHash,
        bytes32 descriptorHash,
        bytes32 policyHash
    );
    event ContentStatusChanged(bytes32 indexed contentId, bool active, uint128 price, bytes32 policyHash);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() { _disableInitializers(); }

    function initialize(address admin) external initializer {
        if (admin == address(0)) revert ZeroAddress();
        __AccessControl_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(GOVERNANCE_ROLE, admin);
        _grantRole(SELLER_MANAGER_ROLE, admin);
    }

    function setSellerStatus(address seller, bool approved, bytes32 sellerRefHash)
        external
        onlyRole(SELLER_MANAGER_ROLE)
    {
        if (seller == address(0)) revert ZeroAddress();

        _sellerInfo[seller] = SellerInfo({
            approved: approved,
            approvedAt: uint48(block.timestamp),
            sellerRefHash: sellerRefHash
        });

        emit SellerStatusChanged(seller, approved, sellerRefHash);
    }

    function registerContent(
        bytes32 contentId,
        uint128 price,
        bytes32 baseContentHash,
        bytes32 descriptorHash,
        bytes32 policyHash
    ) external {
        if (!_sellerInfo[msg.sender].approved) revert NotApprovedSeller();
        if (_content[contentId].seller != address(0)) revert ContentAlreadyExists(contentId);

        _content[contentId] = ContentData({
            seller: msg.sender,
            price: price,
            active: true,
            baseContentHash: baseContentHash,
            descriptorHash: descriptorHash,
            policyHash: policyHash
        });

        emit ContentRegistered(contentId, msg.sender, price, baseContentHash, descriptorHash, policyHash);
    }

    function setContentStatus(
        bytes32 contentId,
        bool active,
        uint128 newPrice,
        bytes32 newPolicyHash
    ) external {
        ContentData storage c = _content[contentId];
        if (c.seller == address(0)) revert ContentNotFound(contentId);
        if (msg.sender != c.seller && !hasRole(GOVERNANCE_ROLE, msg.sender)) revert AccessControlUnauthorizedAccount(msg.sender, GOVERNANCE_ROLE);

        c.active = active;
        c.price = newPrice;
        c.policyHash = newPolicyHash;

        emit ContentStatusChanged(contentId, active, newPrice, newPolicyHash);
    }

    function isSellerApproved(address seller) external view override returns (bool) {
        return _sellerInfo[seller].approved;
    }

    function content(bytes32 contentId) external view override returns (ContentView memory) {
        ContentData memory c = _content[contentId];
        return ContentView({
            seller: c.seller,
            price: c.price,
            active: c.active,
            baseContentHash: c.baseContentHash,
            descriptorHash: c.descriptorHash,
            policyHash: c.policyHash
        });
    }

    function _authorizeUpgrade(address) internal override onlyRole(GOVERNANCE_ROLE) {}

    uint256[50] private __gap;
}
