# TEE simulato

- `proof.py`      formato delle prove (identico a `AttestationVerifierMock._verify`: abi.encode + EIP-191 su 32 byte)
- `key_manager.py` finto key manager (chiavi I/O, chiave di stato, chiavi transazionali, via HKDF)
- `ecies.py`      X25519 + HKDF + AES-GCM per token e messaggi cifrati
- `paillier.py`   Paillier minimale per il token del nonce (sostituibile con la tua implementazione)
- `tee.py`        `TEESimulator`: `deploy`, `phase_one`, `phase_two`; helper `make_buyer_proof` / `make_seller_proof`
- `test_tee.py`   13 test (`python -m pytest -q`)

Uso con web3 (prossimo passo): `submitPhaseOne(purchaseId, data.as_tuple(), proof.as_tuple())`,
`submitPhaseTwoFinalization(purchaseId, data.as_tuple(), proof.as_tuple())`.
La chiave `signing_key` deve avere SIGNER_ROLE sul verifier e la misura va abilitata con `setMeasurement`.
