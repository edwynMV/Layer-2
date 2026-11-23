"""Cifratura ibrida semplice: X25519 effimera + HKDF + AES-GCM.

Serve per i token e per i messaggi cifrati verso buyer, seller e TEE.
Formato del blob: pubkey effimera (32) || nonce (12) || ciphertext+tag.
"""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def new_keypair() -> tuple[X25519PrivateKey, bytes]:
    sk = X25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(shared: bytes, eph_pub: bytes, rcpt_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"wm-ecies" + eph_pub + rcpt_pub).derive(shared)


def encrypt_to(recipient_pub: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    eph_sk, eph_pub = new_keypair()
    shared = eph_sk.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key = _derive(shared, eph_pub, recipient_pub)
    nonce = os.urandom(12)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_with(recipient_sk: X25519PrivateKey, blob: bytes, aad: bytes = b"") -> bytes:
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    rcpt_pub = recipient_sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = recipient_sk.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = _derive(shared, eph_pub, rcpt_pub)
    return AESGCM(key).decrypt(nonce, ct, aad)


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
