"""
Watermarking "in chiaro": due tecniche, SS (spread spectrum) e QIM.

Idea comune: il watermark non viene sommato "a caso" ma come una piccola
variazione intera `delta` di ogni pixel:   immagine_marcata = immagine + delta.
Siccome la cifratura di Paillier permette di SOMMARE un numero a un valore
cifrato senza decifrarlo, lo stesso `delta` si potra' inserire anche nel
contenuto cifrato (vedi homomorphic.py).

Ogni bit del payload "possiede" un gruppo di pixel scelti da una chiave
segreta; ripetere il bit su tanti pixel fa da codice correttore d'errore
(repetition code).
"""
import io

import numpy as np
from PIL import Image


# ---------------------------------------------------------------- immagine
def load_image(path, n=64):
    """Apre la foto, la rende in bianco e nero (un valore 0-255 per pixel) e la
    ridimensiona a n x n."""
    im = Image.open(path).convert("L").resize((n, n))
    return np.asarray(im, dtype=np.int64)


# ---------------------------------------------------------------- chiave
def pixel_groups(num_pixels, num_bits, key):
    """Assegna a ogni bit un gruppo di pixel, in modo segreto (dipende da key)."""
    perm = np.random.default_rng(key).permutation(num_pixels)
    return [perm[j::num_bits] for j in range(num_bits)]


def chips(num_pixels, key):
    """Sequenza pseudo-casuale di +1/-1, una per pixel (serve a SS)."""
    return np.random.default_rng(key + 1).choice([-1, 1], size=num_pixels)


# ---------------------------------------------------------------- SS
def ss_delta(x, bits, key, alpha=3):
    """Variazione intera da sommare ai pixel: +-alpha secondo bit e chip."""
    flat = x.ravel()
    s = chips(flat.size, key)
    delta = np.zeros(flat.size, dtype=np.int64)
    for j, idx in enumerate(pixel_groups(flat.size, len(bits), key)):
        delta[idx] = alpha * (2 * int(bits[j]) - 1) * s[idx]
    return delta.reshape(x.shape)


def ss_extract(y, x_original, num_bits, key):
    """Estrazione per correlazione. Serve l'originale: il venditore lo possiede
    (nell'arbitrato confronta la copia pirata con l'originale)."""
    r = (y - x_original).ravel().astype(float)
    s = chips(r.size, key)
    out = []
    for idx in pixel_groups(r.size, num_bits, key):
        out.append(1 if np.sum(r[idx] * s[idx]) > 0 else 0)
    return np.array(out)


# ---------------------------------------------------------------- QIM
def _quantize(v, bit, step):
    """Punto del reticolo del bit (0 o 1) piu' vicino a v."""
    d = bit * step // 2
    return np.rint((v - d) / step) * step + d


def qim_delta(x, bits, key, step=8):
    """Variazione che porta ogni pixel sul reticolo del suo bit."""
    flat = x.ravel().astype(float)
    delta = np.zeros(flat.size, dtype=np.int64)
    for j, idx in enumerate(pixel_groups(flat.size, len(bits), key)):
        delta[idx] = (_quantize(flat[idx], int(bits[j]), step) - flat[idx]).astype(np.int64)
    return delta.reshape(x.shape)


def qim_extract(y, num_bits, key, step=8):
    """Estrazione "cieca": non serve ne' l'originale ne' altro."""
    flat = y.ravel().astype(float)
    out = []
    for idx in pixel_groups(flat.size, num_bits, key):
        d0 = np.abs(flat[idx] - _quantize(flat[idx], 0, step))
        d1 = np.abs(flat[idx] - _quantize(flat[idx], 1, step))
        out.append(1 if np.sum(d0 - d1) > 0 else 0)   # > 0: piu' vicino al reticolo 1
    return np.array(out)


# ---------------------------------------------------------------- misure
def clip8(a):
    return np.clip(a, 0, 255)


def psnr(a, b):
    mse = np.mean((a.astype(float) - b.astype(float)) ** 2)
    return float("inf") if mse == 0 else 10 * np.log10(255 ** 2 / mse)


def ber(a, b):
    """Frazione di bit sbagliati (0 = tutti giusti, 0.5 = a caso)."""
    return float(np.mean(np.asarray(a) != np.asarray(b)))


# ---------------------------------------------------------------- attacchi
def attack_noise(y, sigma, seed=0):
    rng = np.random.default_rng(seed)
    return clip8(np.rint(y + rng.normal(0, sigma, y.shape))).astype(np.int64)


def attack_jpeg(y, quality):
    buf = io.BytesIO()
    Image.fromarray(y.astype(np.uint8)).save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    return np.asarray(Image.open(buf), dtype=np.int64)
