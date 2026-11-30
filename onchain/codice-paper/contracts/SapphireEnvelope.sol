// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Sapphire} from "@oasisprotocol/sapphire-contracts/contracts/Sapphire.sol";

library SapphireEnvelope {
    function sealToPeer(
        Sapphire.Curve25519PublicKey peerPk,
        bytes memory plaintext,
        bytes memory ad
    ) internal view returns (bytes memory ciphertext, bytes32 nonce, Sapphire.Curve25519PublicKey ephPk) {
        (ephPk, Sapphire.Curve25519SecretKey ephSk) = Sapphire.generateCurve25519KeyPair("wm-protocol");
        bytes32 key = Sapphire.deriveSymmetricKey(peerPk, ephSk);
        nonce = keccak256(Sapphire.randomBytes(32, "wm-nonce"));
        ciphertext = Sapphire.encrypt(key, nonce, plaintext, ad);
    }
}
