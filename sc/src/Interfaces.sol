// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Pluggable verifier for TEE / ROFL / committee attestations.
/// Production deployments should replace the mock implementation with a DCAP/ROFL/oracle-backed verifier.
interface IWatermarkAttestationVerifier {
    struct ExecProof {
        bytes32 measurement;      // MRENCLAVE / policy hash / runtime hash
        bytes32 envelopeHash;     // Hash of the result envelope being approved
        bytes32 attestationHash;  // Hash of quote / evidence / report
        address worker;           // TEE worker or oracle-reported worker
        uint64  validUntil;       // Expiry for replay protection
        bytes   signature;        // Committee/oracle signature or packed proof
    }

    function verifyPhaseOne(
        bytes32 purchaseId,
        bytes32 resultHash,
        ExecProof calldata proof
    ) external view returns (bool);

    function verifyPhaseTwo(
        bytes32 purchaseId,
        bytes32 resultHash,
        ExecProof calldata proof
    ) external view returns (bool);
}

interface IWatermarkRegistry {
    struct ContentView {
        address seller;
        uint128 price;
        bool active;
        bytes32 baseContentHash;
        bytes32 descriptorHash;
        bytes32 policyHash;
    }

    function content(bytes32 contentId) external view returns (ContentView memory);
    function isSellerApproved(address seller) external view returns (bool);
}
