"""Simulatore del TEE ("il notaio") per il protocollo di watermarking confidenziale.

Fa quello che nell'articolo fa il nodo TEE (SGX/Sapphire):
  - deploy: chiede al key manager le chiavi e pubblica chiave pubblica + impegno sullo stato
  - fase 1: genera nonce, token omomorfo del nonce, stato cifrato e digest, token per buyer e seller
  - fase 2: confronta le prove di buyer e seller con quanto registrato in fase 1 (e con la chain),
            produce licenza, impegno sul watermark, riferimento di arbitrato e materiale di decifratura
  - in entrambe le fasi firma l'esito nel formato che AttestationVerifierMock controlla

NON è sicuro: simula soltanto. Tutto il segreto sta in memoria Python.
"""
#todo