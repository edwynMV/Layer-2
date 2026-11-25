"""
Inserimento del watermark SUL CONTENUTO CIFRATO (omomorfico), con Paillier.

Paillier permette: cifrato(a) combinato con b  ->  cifrato(a + b)
senza mai conoscere a. Quindi il venditore puo' inserire il watermark in una
copia che non puo' leggere.
"""
import time

import numpy as np
from phe import paillier


# Ruoli, come nel protocollo dell'articolo:
#   - il COMPRATORE genera la coppia di chiavi e tiene la chiave privata;
#   - il VENDITORE cifra l'originale con la chiave PUBBLICA del compratore, somma il
#     delta del watermark e rimanda il risultato;
#   - il COMPRATORE decifra e ottiene la sua copia personalizzata, senza conoscere
#     il watermark.

def keygen(key_bits=1024):
    return paillier.generate_paillier_keypair(n_length=key_bits)


def encrypt_image(pub, x):
    return [pub.encrypt(int(v)) for v in x.ravel()]


def embed_encrypted(enc, delta):
    """
    E(x) + delta  ->  E(x + delta). 
    
    Il passo `obfuscate` ri-randomizza il
    cifrato: senza, il compratore potrebbe confrontarlo con quello che ha
    mandato e ricavare il delta (cioe' il watermark).
    
    a quanto pare è uno std
    """
    d = delta.ravel()
    out = []
    for c, v in zip(enc, d):
        c2 = c + int(v)
        c2.obfuscate()
        out.append(c2)
    return out


def decrypt_image(priv, enc, shape):
    return np.array([priv.decrypt(c) for c in enc], dtype=np.int64).reshape(shape)


def ciphertext_bytes(enc):
    return sum((c.ciphertext(be_secure=False).bit_length() + 7) // 8 for c in enc)


def timed(fn, *a):
    t = time.perf_counter()
    r = fn(*a)
    return r, time.perf_counter() - t
