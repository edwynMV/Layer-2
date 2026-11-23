// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "./Interfaces.sol";

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract AttestationVerifierMock is AccessControl, IWatermarkAttestationVerifier {
    using ECDSA for bytes32;

    bytes32 public constant SIGNER_ROLE = keccak256("SIGNER_ROLE");
    mapping(bytes32 => bool) public allowedMeasurements;

    event MeasurementAllowed(bytes32 indexed measurement, bool allowed);

    constructor(address admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(SIGNER_ROLE, admin);
    }

    function setMeasurement(bytes32 measurement, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        allowedMeasurements[measurement] = allowed;
        emit MeasurementAllowed(measurement, allowed);
    }

    function verifyPhaseOne(
        bytes32 purchaseId,
        bytes32 resultHash,
        ExecProof calldata proof
    ) external view override returns (bool) {
        return _verify("PHASE1", purchaseId, resultHash, proof);
    }

    function verifyPhaseTwo(
        bytes32 purchaseId,
        bytes32 resultHash,
        ExecProof calldata proof
    ) external view override returns (bool) {
        return _verify("PHASE2", purchaseId, resultHash, proof);
    }

    function _verify(
        string memory domain,
        bytes32 purchaseId,
        bytes32 resultHash,
        ExecProof calldata proof
    ) internal view returns (bool) {
        if (!allowedMeasurements[proof.measurement]) return false;
        if (proof.validUntil < block.timestamp) return false;

        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(
                abi.encode(
                    keccak256(bytes(domain)),
                    block.chainid,
                    purchaseId,
                    resultHash,
                    proof.measurement,
                    proof.envelopeHash,
                    proof.attestationHash,
                    proof.worker,
                    proof.validUntil
                )
            )
        );

        address signer = digest.recover(proof.signature);
        return hasRole(SIGNER_ROLE, signer);
    }
}
