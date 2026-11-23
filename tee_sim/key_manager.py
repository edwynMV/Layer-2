"""Gestore di chiavi simulato (il "key manager" dell'articolo).

Dà al TEE: una coppia di chiavi per cifrare input/output del contratto
e una chiave simmetrica per lo stato. Tutto derivato da un segreto master
con HKDF, quindi riavviando il simulatore con lo stesso master si ottengono
le stesse chiavi (come un KMS vero che sopravvive ai riavvii).
"""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _hkdf(master: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


class KeyManager:
    def __init__(self, master_secret: bytes | None = None):
        self._master = master_secret or os.urandom(32)

    def io_keypair(self, contract_id: bytes) -> tuple[X25519PrivateKey, bytes]:
        seed = _hkdf(self._master, b"io-key" + contract_id)
        sk = X25519PrivateKey.from_private_bytes(seed)
        pk = sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return sk, pk

    def state_key(self, contract_id: bytes) -> bytes:
        return _hkdf(self._master, b"state-key" + contract_id)

    def transaction_keypair(self, purchase_id: bytes) -> tuple[X25519PrivateKey, bytes]:
        """Coppia di chiavi transazionali della fase uno (una per acquisto)."""
        seed = _hkdf(self._master, b"tx-key" + purchase_id)
        sk = X25519PrivateKey.from_private_bytes(seed)
        pk = sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return sk, pk
