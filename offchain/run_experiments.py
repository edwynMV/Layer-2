"""
Esperimenti sul watermarking (parte off-chain).

Uso:    python run_experiments.py [--image item.png] [--size 64] [--key-bits 1024]
Output: cartella results/ con tabelle .csv e grafici .png

Richiede nella stessa cartella: watermark.py e homomorphic.py
"""
import argparse
import csv
import os

import numpy as np
import matplotlib
matplotlib.use("Agg")                      # disegna su file, senza aprire finestre
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

import watermark as wm
import homomorphic as hom


ap = argparse.ArgumentParser()
ap.add_argument("--image", default="item.png", help="foto da marcare (default: item.png)")
ap.add_argument("--size", type=int, default=64, help="lato dell'immagine in pixel")
ap.add_argument("--key-bits", type=int, default=1024, help="bit della chiave Paillier")
ap.add_argument("--bits", type=int, default=32, help="bit del watermark")
ap.add_argument("--trials", type=int, default=30, help="ripetizioni per le statistiche")
ap.add_argument("--skip-hom", action="store_true", help="salta la parte cifrata (lenta)")
args = ap.parse_args()
os.makedirs("results", exist_ok=True)

x = wm.load_image(args.image, args.size)
L = args.bits
ALPHA, STEP = 3, 8
#!!!! 
#SS E QIM

# ---------------------------------------------------------- metodi
def embed(method, x, bits, key):
    return wm.ss_delta(x, bits, key, ALPHA) if method == "SS" else wm.qim_delta(x, bits, key, STEP)


def extract(method, y, x, L, key):
    return wm.ss_extract(y, x, L, key) if method == "SS" else wm.qim_extract(y, L, key, STEP)


attacks = [("nessuno", lambda y: y)]
attacks += [(f"rumore s={s}", (lambda s: lambda y: wm.attack_noise(y, s))(s)) for s in (2, 4, 8)]
attacks += [(f"JPEG q={q}", (lambda q: lambda y: wm.attack_jpeg(y, q))(q)) for q in (90, 70, 50)]

# ---------------------------------------------------------- 1) in chiaro
rows = []
for method in ("SS", "QIM"):
    psnrs = []
    ber_by_attack = {name: [] for name, _ in attacks}

    for t in range(args.trials):
        rng = np.random.default_rng(100 + t)
        bits = rng.integers(0, 2, L)
        key = 1000 + t
        y = wm.clip8(x + embed(method, x, bits, key))
        psnrs.append(wm.psnr(x, y))

        for name, atk in attacks:
            ber_by_attack[name].append(wm.ber(bits, extract(method, atk(y), x, L, key)))


    for name, _ in attacks:
        rows.append([method, name, round(float(np.mean(psnrs)), 2),
                     round(float(np.mean(ber_by_attack[name])), 4)])

with open("results/watermark_in_chiaro.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["metodo", "attacco", "PSNR_dB", "BER_medio"]); w.writerows(rows)

print(f"\n=== Watermark in chiaro (immagine {args.size}x{args.size}, {L} bit, {args.trials} prove) ===")
print(f"{'metodo':6} {'attacco':14} {'PSNR dB':>8} {'BER medio':>10}")
for r in rows:
    print(f"{r[0]:6} {r[1]:14} {r[2]:8.2f} {r[3]:10.4f}")

# ---------------------------------------------------------- 2) omomorfico
if not args.skip_hom:
    print(f"\n=== Inserimento sul contenuto CIFRATO (Paillier {args.key_bits} bit) ===")
    pub, priv = hom.keygen(args.key_bits)

    hrows, att_rows = [], []
    bits = np.random.default_rng(7).integers(0, 2, L)
    key = 4242

    enc, t_enc = hom.timed(hom.encrypt_image, pub, x)

    for method in ("SS", "QIM"):
        delta = embed(method, x, bits, key)
        enc_w, t_emb = hom.timed(hom.embed_encrypted, enc, delta)
        dec, t_dec = hom.timed(hom.decrypt_image, priv, enc_w, x.shape)

        identical = bool(np.array_equal(dec, x + delta))  
                  # cifrato == chiaro?

        y = wm.clip8(dec)
        recovered = extract(method, y, x, L, key)


        hrows.append([method, args.size, args.key_bits, round(t_enc, 2), round(t_emb, 2),
                      round(t_dec, 2), identical, wm.ber(bits, recovered),
                      round(wm.psnr(x, y), 2)])
        
        print(f"{method:4} cifra={t_enc:6.2f}s  inserisce={t_emb:6.2f}s  decifra={t_dec:6.2f}s  "
              f"risultato identico al chiaro: {identical}  BER={wm.ber(bits, recovered):.3f}")


        
        # il pirata ha la copia DECIFRATA: la attacca e il venditore rilegge il watermark
        for name, atk in attacks:
            att_rows.append([method, name, wm.ber(bits, extract(method, atk(y), x, L, key))])

            
    size_plain = x.size  # 1 byte per pixel
    size_enc = hom.ciphertext_bytes(enc)
    print(f"Dimensione: in chiaro {size_plain} byte -> cifrato {size_enc} byte "
          f"(x{size_enc / size_plain:.0f})")

    print("\nCatena completa: cifro -> inserisco -> decifro -> il pirata attacca -> estraggo")
    print(f"{'metodo':6} {'attacco':14} {'BER':>6}")
    for r in att_rows:
        print(f"{r[0]:6} {r[1]:14} {r[2]:6.3f}")

    with open("results/watermark_omomorfico.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metodo", "lato_px", "bit_chiave", "t_cifratura_s", "t_inserimento_s",
                    "t_decifratura_s", "identico_al_chiaro", "BER", "PSNR_dB"])
        w.writerows(hrows)
    with open("results/watermark_omomorfico_attacchi.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metodo", "attacco", "BER"])
        w.writerows([[m, a, round(b, 4)] for m, a, b in att_rows])


#questo sotto fatto con ia, da studiare 
# ---------------------------------------------------------- immagini di esempio
# originale, copie marcate e differenza ingrandita
bits = np.random.default_rng(7).integers(0, 2, L)
AMPL = 25                                   # ingrandimento della differenza
marked = {
    "SS": wm.clip8(x + wm.ss_delta(x, bits, 4242, ALPHA)),
    "QIM": wm.clip8(x + wm.qim_delta(x, bits, 4242, STEP)),
}
fig, axs = plt.subplots(1, 5, figsize=(14, 3.2))
axs[0].imshow(x, cmap="gray", vmin=0, vmax=255); axs[0].set_title("originale")
axs[1].imshow(marked["SS"], cmap="gray", vmin=0, vmax=255); axs[1].set_title("con SS")
axs[2].imshow(marked["QIM"], cmap="gray", vmin=0, vmax=255); axs[2].set_title("con QIM")
# differenza (marcata - originale): grigio medio = nessuna variazione, chiaro = +, scuro = -
for a, m in ((axs[3], "SS"), (axs[4], "QIM")):
    a.imshow(wm.clip8(128 + AMPL * (marked[m] - x)), cmap="gray", vmin=0, vmax=255)
    a.set_title(f"differenza {m} (x{AMPL})")
for a in axs: a.axis("off")
fig.tight_layout(); fig.savefig("results/esempio_immagini.png", dpi=150)

# ---------------------------------------------------------- ingrandimento
# un pezzo al centro dell'immagine: senza watermark (originale), con SS e con QIM
Z = max(12, args.size // 4)                 # lato del ritaglio, in pixel
r0 = c0 = (args.size - Z) // 2
crop = (slice(r0, r0 + Z), slice(c0, c0 + Z))
fig, axs = plt.subplots(1, 4, figsize=(14, 3.8))
axs[0].imshow(x, cmap="gray", vmin=0, vmax=255)
axs[0].add_patch(Rectangle((c0 - 0.5, r0 - 0.5), Z, Z, fill=False, edgecolor="red", lw=1.5))
axs[0].set_title("originale (riquadro = zoom)")
for a, img, t in ((axs[1], x, "senza watermark"),
                  (axs[2], marked["SS"], "con SS"),
                  (axs[3], marked["QIM"], "con QIM")):
    a.imshow(img[crop], cmap="gray", vmin=0, vmax=255, interpolation="nearest")
    a.set_title(f"zoom {Z}x{Z} px: {t}")
for a in axs: a.axis("off")
fig.tight_layout(); fig.savefig("results/ingrandimento.png", dpi=150)

print("\nRisultati salvati nella cartella results/")
