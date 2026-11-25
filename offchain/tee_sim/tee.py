"""Simulatore del TEE ("il notaio") per il protocollo di watermarking confidenziale.

Fa quello che nell'articolo fa il nodo TEE (SGX/Sapphire):
  - deploy: chiede al key manager le chiavi e pubblica chiave pubblica + impegno sullo stato
  - fase 1: genera nonce, token omomorfo del nonce, stato cifrato e digest, token per buyer e seller
  - fase 2: confronta le prove di buyer e seller con quanto registrato in fase 1 (e con la chain),
            produce licenza, impegno sul watermark, riferimento di arbitrato e materiale di decifratura
  - in entrambe le fasi firma l'esito nel formato che AttestationVerifierMock controlla

NON è sicuro: simula soltanto. Tutto il segreto sta in memoria Python.

Il TEE e' "senza stato": tra fase 1 e fase 2 non ricorda nulla. Lo stato esce cifrato
(state_cipher, con la chiave del key manager) e viene riconsegnato in fase 2.
"""
import json
import os
import time

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from eth_account import Account
from eth_utils.crypto import keccak
from phe import paillier

import ecies
import homomorphic as hom
import proof as pf
import watermark as wm
from key_manager import KeyManager

CODE = b"watermark-tee v2: key manager + fase1 + fase2 (SS/QIM + Paillier)"
PHASE1 = "PHASE1"
PHASE2 = "PHASE2"


def _hk(secret: bytes, info: bytes, n: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=None, info=info).derive(secret)


def _j(o) -> bytes:
    return json.dumps(o, sort_keys=True).encode()


class TEEError(Exception):
    pass


class TEESimulator:
    def __init__(self, signer_key: str | None = None, master_secret: bytes | None = None,
                 chain_id: int = 31337, contract_id: bytes = b"watermark-core",
                 validity_s: int = 3600, wm_bits: int = 32, method: str = "SS"):
        
        self.km = KeyManager(master_secret)
        self.contract_id = contract_id
        self.chain_id = chain_id
        self.validity_s = validity_s
        self.wm_bits = wm_bits
        self.method = method
        self._acct = Account.from_key(signer_key) if signer_key else Account.create()
        self._key = self._acct.key.hex()
        self.worker = self._acct.address                   # va messo in SIGNER_ROLE
        self.measurement = keccak(CODE)                    # in un TEE vero: MRENCLAVE
        self._io_sk, self.io_pub = self.km.io_keypair(contract_id)

    # ------------------------------------------------------------ utilita'
    def _attestation(self, purchase_id: bytes, report: bytes) -> bytes:
        """Finto "quote" hardware."""
        return keccak(self.measurement + purchase_id + report + int(time.time()).to_bytes(8, "big"))

    def _sign(self, domain, purchase_id, res_hash, envelope, attestation) -> pf.ExecProof:
        return pf.sign_proof(self._key, domain, self.chain_id, purchase_id, res_hash,
                             self.measurement, envelope, attestation, self.worker,
                             int(time.time()) + self.validity_s)

    # ------------------------------------------------------------ deploy
    def deploy(self) -> dict:
        """Pubblica la chiave pubblica di ingresso e un impegno sullo stato iniziale."""
        sealed0 = ecies.seal(self.km.state_key(self.contract_id), b"{}", self.contract_id)
        return {"io_pub": self.io_pub, "state_commitment": keccak(sealed0),
                "measurement": self.measurement, "worker": self.worker}

    # ------------------------------------------------------------ fase 1
    def phase_one(self, purchase_id: bytes, request_blob: bytes, seller_pub: bytes):
        """request_blob = ECIES verso il TEE di {buyer_pub, paillier_n, content_id} (hex).
        Ritorna (dati_on_chain, prova, state_cipher, token_buyer, token_seller)."""
        req = json.loads(ecies.decrypt_with(self._io_sk, request_blob, purchase_id))
        buyer_pub = bytes.fromhex(req["buyer_pub"])
        pk = paillier.PaillierPublicKey(int(req["paillier_n"]))

        nonce = os.urandom(32)
        # token omomorfo del nonce: cifrato col Paillier del compratore (il TEE non gli
        # serve per decifrare, solo come "ricevuta" che solo chi ha la chiave puo' aprire)
        token_ct = pk.encrypt(int.from_bytes(nonce[:8], "big")).ciphertext(be_secure=False)
        _, tx_pub = self.km.transaction_keypair(purchase_id)

        state = {"nonce": nonce.hex(), "buyer_pub": req["buyer_pub"], "seller_pub": seller_pub.hex(),
                 "paillier_n": req["paillier_n"], "content_id": req["content_id"],
                 "token": str(token_ct), "method": self.method, "bits": self.wm_bits}
        state_cipher = ecies.seal(self.km.state_key(self.contract_id), _j(state), purchase_id)

        tok = _j({"token": str(token_ct), "tx_pub": tx_pub.hex()})
        token_buyer = ecies.encrypt_to(buyer_pub, tok, purchase_id)
        token_seller = ecies.encrypt_to(seller_pub, tok, purchase_id)

        data = {
            "stateCipherHash": keccak(state_cipher),
            "stateDigest": keccak(purchase_id + nonce),            # impegno sul nonce
            "sellerTokenHash": keccak(token_seller),
            "buyerTokenHash": keccak(token_buyer),
            "txPublicKeyHash": keccak(tx_pub),
        }
        data["attestationHash"] = self._attestation(purchase_id, data["stateDigest"])
        res = pf.result_hash(["bytes32"] * 6, [data[k] for k in (
            "stateCipherHash", "stateDigest", "sellerTokenHash", "buyerTokenHash",
            "txPublicKeyHash", "attestationHash")])
        envelope = keccak(state_cipher)
        prova = self._sign(PHASE1, purchase_id, res, envelope, data["attestationHash"])
        return data, prova, state_cipher, token_buyer, token_seller

    # ------------------------------------------------------------ fase 2
    def phase_two(self, purchase_id: bytes, state_cipher: bytes, buyer_proof: bytes,
                  seller_proof: bytes, chain_view: dict, enc, shape, x_plain=None,
                  alpha: int = 3, step: int = 8):
        """buyer_proof / seller_proof: ECIES verso il TEE di {"token": ...} (il token che
        ciascuno ha ricevuto in fase 1). chain_view: cio' che il TEE legge dalla chain
        {status, stateCipherHash, buyerTokenHash, sellerTokenHash}.
        Ritorna (copia_cifrata, dati_on_chain, prova, record_arbitrato_per_venditore,
        materiale_per_compratore)."""
        try:
            st = json.loads(ecies.unseal(self.km.state_key(self.contract_id), state_cipher, purchase_id))
        except Exception as e:
            raise TEEError("stato non valido") from e

        # 1) lo stato e' quello pubblicato in fase 1?
        if keccak(state_cipher) != chain_view["stateCipherHash"]:
            raise TEEError("stato diverso da quello on-chain")
        if chain_view.get("status") != "Delivered":
            raise TEEError("acquisto non in stato Delivered")
        # 2) buyer e seller conoscono entrambi il token di fase 1?
        for who, blob in (("buyer", buyer_proof), ("seller", seller_proof)):
            try:
                tok = json.loads(ecies.decrypt_with(self._io_sk, blob, purchase_id))["token"]
            except Exception as e:
                raise TEEError(f"prova {who} illeggibile") from e
            if tok != st["token"]:
                raise TEEError(f"prova {who} errata")

        # 3) il watermark deriva dal nonce segreto: nessuno lo sceglie, nessuno lo conosce
        nonce = bytes.fromhex(st["nonce"])
        bits = np.unpackbits(np.frombuffer(_hk(nonce, b"wm-bits" + purchase_id, 32), dtype=np.uint8))[:st["bits"]]
        key = int.from_bytes(_hk(nonce, b"wm-key" + purchase_id, 4), "big")
        blind = _hk(nonce, b"wm-blind" + purchase_id, 16)
        commitment = keccak(bytes(int(b) for b in bits) + key.to_bytes(4, "big") + blind)

        if st["method"] == "SS":
            delta = wm.ss_delta(np.zeros(shape, dtype=np.int64), bits, key, alpha)  # indipendente dai pixel
        else:
            if x_plain is None:
                raise TEEError("QIM richiede il contenuto in chiaro nel TEE")
            delta = wm.qim_delta(x_plain, bits, key, step)
        enc_w = hom.embed_encrypted(enc, delta)                     # E(x)+delta, ri-randomizzato
        nbytes = (int(st["paillier_n"]).bit_length() * 2 + 7) // 8
        cipher_hash = keccak(b"".join(c.ciphertext(be_secure=False).to_bytes(nbytes, "big") for c in enc_w))

        # 4) cio' che esce: materiale per il venditore (arbitrato) e per il compratore (licenza)
        record = {"bits": [int(b) for b in bits], "key": key, "blind": blind.hex(),
                  "method": st["method"], "commitment": "0x" + commitment.hex()}
        seller_blob = ecies.encrypt_to(bytes.fromhex(st["seller_pub"]), _j(record), purchase_id)
        license_digest = keccak(purchase_id + bytes.fromhex(st["content_id"][2:] if st["content_id"].startswith("0x") else st["content_id"]) + commitment)
        buyer_blob = ecies.encrypt_to(bytes.fromhex(st["buyer_pub"]),
                                      _j({"license": "0x" + license_digest.hex(),
                                          "cipher_hash": "0x" + cipher_hash.hex()}), purchase_id)
        data = {
            "licenseDigest": license_digest,
            "watermarkCommitment": commitment,
            "arbitrationRef": keccak(b"ARB" + purchase_id + commitment),
            "buyerDecryptKeyHash": keccak(buyer_blob),
        }
        data["attestationHash"] = self._attestation(purchase_id, cipher_hash)
        res = pf.result_hash(["bytes32"] * 5, [data[k] for k in (
            "licenseDigest", "watermarkCommitment", "arbitrationRef",
            "buyerDecryptKeyHash", "attestationHash")])
        envelope = keccak(cipher_hash + res)
        prova = self._sign(PHASE2, purchase_id, res, envelope, data["attestationHash"])
        return enc_w, data, prova, seller_blob, buyer_blob


# ---------------------------------------------------------------- arbitrato (lato venditore)
def arbitrate(record: dict, onchain_commitment: bytes, suspect, original):
    """1) il record segreto corrisponde all'impegno on-chain?  2) estrae il watermark dalla
    copia sospetta e calcola il BER rispetto ai bit del record (basso = copia colpevole)."""
    bits = np.array(record["bits"])
    ok = keccak(bytes(record["bits"]) + record["key"].to_bytes(4, "big") +
                bytes.fromhex(record["blind"])) == onchain_commitment
    if record["method"] == "SS":
        got = wm.ss_extract(suspect, original, len(bits), record["key"])
    else:
        got = wm.qim_extract(suspect, len(bits), record["key"])
    return ok, wm.ber(bits, got)
