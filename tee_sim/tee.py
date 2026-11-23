"""Simulatore del TEE ("il notaio") per il protocollo di watermarking confidenziale.

Fa quello che nell'articolo fa il nodo TEE (SGX/Sapphire):
  - deploy: chiede al key manager le chiavi e pubblica chiave pubblica + impegno sullo stato
  - fase 1: genera nonce, token omomorfo del nonce, stato cifrato e digest, token per buyer e seller
  - fase 2: confronta le prove di buyer e seller con quanto registrato in fase 1 (e con la chain),
            produce licenza, impegno sul watermark, riferimento di arbitrato e materiale di decifratura
  - in entrambe le fasi firma l'esito nel formato che AttestationVerifierMock controlla

NON è sicuro: simula soltanto. Tutto il segreto sta in memoria Python.
"""
import hmac
import json
import os
import time
from dataclasses import dataclass

from eth_account import Account
from eth_utils import keccak

import ecies
from key_manager import KeyManager
from paillier import Paillier
from proof import PHASE1, PHASE2, ExecProof, result_hash, sign_proof


class TEEError(Exception):
    """Controllo fallito dentro il TEE: la transazione va abortita e ripetuta."""


B32 = "bytes32"


# ---------- funzioni pubbliche usate anche dall'arbitrato ----------

def watermark_commitment(watermark: bytes, salt: bytes) -> bytes:
    return keccak(b"WMCOMMIT" + salt + watermark)


def arbitration_ref(watermark: bytes) -> bytes:
    """Chiave con cui il seller ritrova la transazione partendo dal watermark estratto."""
    return keccak(b"ARB" + watermark)


def license_digest(purchase_id: bytes, state_digest: bytes, buyer_token_hash: bytes,
                   seller_token_hash: bytes, watermarked_cipher_hash: bytes) -> bytes:
    return keccak(b"LICENSE" + purchase_id + state_digest + buyer_token_hash
                  + seller_token_hash + watermarked_cipher_hash)


# ---------- strutture dati ----------

@dataclass
class PhaseOneData:
    stateCipherHash: bytes
    stateDigest: bytes
    sellerTokenHash: bytes
    buyerTokenHash: bytes
    txPublicKeyHash: bytes
    attestationHash: bytes

    def as_tuple(self):
        return (self.stateCipherHash, self.stateDigest, self.sellerTokenHash,
                self.buyerTokenHash, self.txPublicKeyHash, self.attestationHash)

    def result_hash(self) -> bytes:
        return result_hash([B32] * 6, list(self.as_tuple()))


@dataclass
class FinalizationData:
    licenseDigest: bytes
    watermarkCommitment: bytes
    arbitrationRef: bytes
    buyerDecryptKeyHash: bytes
    attestationHash: bytes

    def as_tuple(self):
        return (self.licenseDigest, self.watermarkCommitment, self.arbitrationRef,
                self.buyerDecryptKeyHash, self.attestationHash)

    def result_hash(self) -> bytes:
        return result_hash([B32] * 5, list(self.as_tuple()))


@dataclass
class PhaseOneResult:
    data: PhaseOneData
    proof: ExecProof
    buyer_token_blob: bytes      # cifrato con la chiave di sessione del buyer
    seller_token_blob: bytes     # cifrato con la chiave di sessione del seller
    state_cipher: bytes          # stato sigillato, da archiviare off-chain
    tx_public_key: bytes


@dataclass
class PhaseTwoResult:
    data: FinalizationData
    proof: ExecProof
    buyer_key_blob: bytes        # materiale di decifratura, cifrato per il buyer
    seller_receipt_blob: bytes   # salt dell'impegno, cifrato per il seller


@dataclass
class _PurchaseState:
    """Stato che nel TEE vero vive solo sigillato; qui lo sigilliamo con la chiave di stato."""
    sealed: bytes
    buyer_pub: bytes
    seller_pub: bytes
    contract_id: bytes
    phase_one: "PhaseOneData"
    done: bool = False


class TEESimulator:
    def __init__(self, signing_key: str, chain_id: int, measurement: bytes,
                 key_manager: KeyManager | None = None, paillier: Paillier | None = None,
                 validity_seconds: int = 3600, clock=time.time):
        self._signing_key = signing_key
        self.worker = Account.from_key(signing_key).address
        self.chain_id = chain_id
        self.measurement = measurement
        self.km = key_manager or KeyManager()
        self.paillier = paillier or Paillier(1024)
        self.validity = validity_seconds
        self._clock = clock
        self._purchases: dict[bytes, _PurchaseState] = {}
        self._contracts: dict[bytes, tuple] = {}

    # ----- deploy -----
    def deploy(self, contract_id: bytes) -> dict:
        """Inizializza il contratto: chiavi dal KM, chiave pubblica, impegno sullo stato iniziale."""
        sk, pk = self.km.io_keypair(contract_id)
        self._contracts[contract_id] = (sk, pk)
        state_key = self.km.state_key(contract_id)
        initial_state = ecies.seal(state_key, b"{}", contract_id)
        report = self._report("DEPLOY", contract_id)
        return {
            "contractId": contract_id,
            "publicKey": pk,
            "stateCommitment": keccak(initial_state),
            "initialState": initial_state,
            "measurement": self.measurement,
            "attestationHash": keccak(report),
            "attestationReport": report,
        }

    def public_key(self, contract_id: bytes) -> bytes:
        return self._contract(contract_id)[1]

    # ----- fase 1 -----
    def phase_one(self, purchase_id: bytes, contract_id: bytes, buyer_session_pub: bytes,
                  seller_session_pub: bytes, onchain: dict | None = None) -> PhaseOneResult:
        """
        onchain (facoltativo): quello che il TEE rilegge dalla chain, es.
            {"buyerOutputKeyHash": bytes32}  -> deve essere keccak(buyer_session_pub)
        """
        self._contract(contract_id)
        if purchase_id in self._purchases:
            raise TEEError("fase 1 già eseguita per questo acquisto")
        if onchain and "buyerOutputKeyHash" in onchain:
            if keccak(buyer_session_pub) != onchain["buyerOutputKeyHash"]:
                raise TEEError("chiave di sessione del buyer diversa da quella impegnata on-chain")

        nonce = int.from_bytes(os.urandom(16), "big")
        nonce_token = self.paillier.encrypt(nonce)               # token omomorfo del nonce
        token_bytes = nonce_token.to_bytes((self.paillier.n2.bit_length() + 7) // 8, "big")
        buyer_token = os.urandom(16) + token_bytes               # token distinti per le due parti
        seller_token = os.urandom(16) + token_bytes

        tx_sk, tx_pub = self.km.transaction_keypair(purchase_id)
        del tx_sk

        state = {
            "nonce": nonce, "buyerToken": buyer_token.hex(), "sellerToken": seller_token.hex(),
        }
        state_key = self.km.state_key(contract_id)
        sealed = ecies.seal(state_key, json.dumps(state).encode(), purchase_id)

        buyer_blob = ecies.encrypt_to(buyer_session_pub, buyer_token, purchase_id + b"B")
        seller_blob = ecies.encrypt_to(seller_session_pub, seller_token, purchase_id + b"S")

        state_digest = keccak(b"STATE" + purchase_id + nonce.to_bytes(16, "big") + token_bytes)
        report = self._report("PHASE1", purchase_id)
        data = PhaseOneData(
            stateCipherHash=keccak(sealed),
            stateDigest=state_digest,
            sellerTokenHash=keccak(seller_blob),
            buyerTokenHash=keccak(buyer_blob),
            txPublicKeyHash=keccak(tx_pub),
            attestationHash=keccak(report),
        )
        proof = self._sign(PHASE1, purchase_id, data.result_hash(), data.as_tuple(), report)

        self._purchases[purchase_id] = _PurchaseState(
            sealed, buyer_session_pub, seller_session_pub, contract_id, data)
        return PhaseOneResult(data, proof, buyer_blob, seller_blob, sealed, tx_pub)

    # ----- fase 2 -----
    def phase_two(self, purchase_id: bytes, contract_id: bytes, buyer_proof_blob: bytes,
                  seller_proof_blob: bytes, onchain: dict | None = None) -> PhaseTwoResult:
        """
        buyer_proof_blob / seller_proof_blob: JSON cifrato con la chiave pubblica del contratto.
          buyer : {"token": hex}
          seller: {"token": hex, "watermark": hex, "watermarkedCipherHash": hex, "decryptMaterial": hex}
        onchain (facoltativo): quello che il TEE rilegge dalla chain
          {"phaseOne": {sellerTokenHash, buyerTokenHash, stateDigest, ...}, "watermarkedCipherHash": bytes32}
        """
        st = self._purchases.get(purchase_id)
        if st is None:
            raise TEEError("fase 1 mai eseguita per questo acquisto")
        if st.done:
            raise TEEError("acquisto già finalizzato")
        p1 = st.phase_one
        io_sk, _ = self._contract(contract_id)

        if onchain and "phaseOne" in onchain:
            chain1 = onchain["phaseOne"]
            for field_name in ("stateDigest", "sellerTokenHash", "buyerTokenHash", "stateCipherHash"):
                if chain1[field_name] != getattr(p1, field_name):
                    raise TEEError(f"{field_name} on-chain diverso da quello della fase 1")

        try:
            buyer_p = json.loads(ecies.decrypt_with(io_sk, buyer_proof_blob, purchase_id + b"PB"))
            seller_p = json.loads(ecies.decrypt_with(io_sk, seller_proof_blob, purchase_id + b"PS"))
        except Exception as e:  # tag GCM errato, JSON rotto...
            raise TEEError(f"prova non decifrabile: {e}") from e

        state = json.loads(ecies.unseal(self.km.state_key(contract_id), st.sealed, purchase_id))
        if not hmac.compare_digest(bytes.fromhex(buyer_p["token"]), bytes.fromhex(state["buyerToken"])):
            raise TEEError("token del buyer non valido")
        if not hmac.compare_digest(bytes.fromhex(seller_p["token"]), bytes.fromhex(state["sellerToken"])):
            raise TEEError("token del seller non valido")

        wm_cipher_hash = bytes.fromhex(seller_p["watermarkedCipherHash"])
        if onchain and "watermarkedCipherHash" in onchain and wm_cipher_hash != onchain["watermarkedCipherHash"]:
            raise TEEError("copia cifrata consegnata diversa da quella registrata on-chain")

        watermark = bytes.fromhex(seller_p["watermark"])
        decrypt_material = bytes.fromhex(seller_p["decryptMaterial"])
        salt = os.urandom(32)

        report = self._report("PHASE2", purchase_id)
        data = FinalizationData(
            licenseDigest=license_digest(purchase_id, p1.stateDigest, p1.buyerTokenHash,
                                         p1.sellerTokenHash, wm_cipher_hash),
            watermarkCommitment=watermark_commitment(watermark, salt),
            arbitrationRef=arbitration_ref(watermark),
            buyerDecryptKeyHash=keccak(decrypt_material),
            attestationHash=keccak(report),
        )
        proof = self._sign(PHASE2, purchase_id, data.result_hash(), data.as_tuple(), report)

        buyer_key_blob = ecies.encrypt_to(st.buyer_pub, decrypt_material, purchase_id + b"K")
        seller_receipt = ecies.encrypt_to(
            st.seller_pub, json.dumps({"salt": salt.hex()}).encode(), purchase_id + b"R")
        st.done = True
        return PhaseTwoResult(data, proof, buyer_key_blob, seller_receipt)

    # ----- interni -----
    def _contract(self, contract_id: bytes):
        if contract_id not in self._contracts:
            raise TEEError("contratto non inizializzato (manca deploy)")
        return self._contracts[contract_id]

    def _report(self, phase: str, ref: bytes) -> bytes:
        """Finto quote di attestazione: nel TEE vero sarebbe il report SGX/DCAP."""
        return json.dumps({
            "phase": phase, "ref": ref.hex(), "measurement": self.measurement.hex(),
            "worker": self.worker, "ts": int(self._clock()), "sim": True,
        }, sort_keys=True).encode()

    def _sign(self, domain: str, purchase_id: bytes, res_hash: bytes, fields: tuple,
              report: bytes) -> ExecProof:
        envelope_hash = keccak(b"ENV" + res_hash + report)
        valid_until = int(self._clock()) + self.validity
        return sign_proof(self._signing_key, domain, self.chain_id, purchase_id, res_hash,
                          self.measurement, envelope_hash, keccak(report), self.worker, valid_until)


# ---------- helper lato client (buyer e seller preparano le prove di fase 2) ----------

def make_buyer_proof(tee_public_key: bytes, purchase_id: bytes, token: bytes) -> bytes:
    msg = json.dumps({"token": token.hex()}).encode()
    return ecies.encrypt_to(tee_public_key, msg, purchase_id + b"PB")


def make_seller_proof(tee_public_key: bytes, purchase_id: bytes, token: bytes, watermark: bytes,
                      watermarked_cipher_hash: bytes, decrypt_material: bytes) -> bytes:
    msg = json.dumps({
        "token": token.hex(), "watermark": watermark.hex(),
        "watermarkedCipherHash": watermarked_cipher_hash.hex(),
        "decryptMaterial": decrypt_material.hex(),
    }).encode()
    return ecies.encrypt_to(tee_public_key, msg, purchase_id + b"PS")
