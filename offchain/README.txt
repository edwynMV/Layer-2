PARTE OFF-CHAIN: watermarking omomorfico

source ~/Documenti/tesi/venv/bin/activate



Esecuzione:
  python run_experiments.py                       # prova veloce (64x64, chiave 1024 bit)
  python run_experiments.py --image foto.jpg      # immagine a caso (pure png)
  python run_experiments.py --key-bits 2048       # chiave piu' sicura (piu' lenta)
  python run_experiments.py --skip-hom            # solo watermark in chiaro (istantaneo)

File:
  watermark.py        SS e QIM, attacchi (rumore, JPEG), misure (PSNR, BER)
  homomorphic.py      cifratura Paillier e inserimento sul cifrato
  run_experiments.py  esegue tutto e salva tabelle e grafici in results/

  extra:
  --size 128: lato dell’immagine in pixel (default 64). Più è grande, più la parte cifrata è lenta.
--bits 32: quanti bit ha il watermark (default 32).
--trials 30: quante ripetizioni per le statistiche sulla parte in chiaro.
