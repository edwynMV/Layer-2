"""Formato delle prove AttestationVerifierMock._verify.

digest = toEthSignedMessageHash(keccak(abi.encode(
    keccak(bytes(domain)), chainid, purchaseId, resultHash,
    measurement, envelopeHash, attestationHash, worker, validUntil)))
"""
from dataclasses import dataclass

from eth_abi.abi import encode

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils.crypto import keccak
from eth_utils.address import to_checksum_address





@dataclass
class ExecProof:
    measurement: bytes
    envelopeHash: bytes
    attestationHash: bytes
    worker: str
    validUntil: int
    signature: bytes

    def as_tuple(self):
        """Ordine dei campi della struct ExecProof, pronto per web3."""
        return (self.measurement, self.envelopeHash, self.attestationHash,
                self.worker, self.validUntil, self.signature)


def result_hash(types: list[str], values: list) -> bytes:
    """CORE"""
    return keccak(encode(types, values))




def proof_digest(domain: str, chain_id: int, purchase_id: bytes, res_hash: bytes,
                 measurement: bytes, envelope_hash: bytes, attestation_hash: bytes,
                 worker: str, valid_until: int) -> bytes:
    inner = keccak(encode(
        ["bytes32", "uint256", "bytes32", "bytes32", "bytes32", "bytes32",
         "bytes32", "address", "uint64"],
        [keccak(domain.encode()), chain_id, purchase_id, res_hash, measurement,
         envelope_hash, attestation_hash, to_checksum_address(worker), valid_until],
    ))
    return inner


def sign_proof(private_key: str, domain: str, chain_id: int, purchase_id: bytes,
               res_hash: bytes, measurement: bytes, envelope_hash: bytes,
               attestation_hash: bytes, worker: str, valid_until: int) -> ExecProof:
    inner = proof_digest(domain, chain_id, purchase_id, res_hash, measurement,
                         envelope_hash, attestation_hash, worker, valid_until)
    # toEthSignedMessageHash(bytes32) == prefisso EIP-191 su 32 byte
    signed = Account.sign_message(encode_defunct(primitive=inner), private_key)
    return ExecProof(measurement, envelope_hash, attestation_hash,
                     to_checksum_address(worker), valid_until, bytes(signed.signature))


def recover_signer(domain: str, chain_id: int, purchase_id: bytes, res_hash: bytes,
                   proof: ExecProof) -> str:
    """VERIFIER"""
    inner = proof_digest(domain, chain_id, purchase_id, res_hash, proof.measurement,
                         proof.envelopeHash, proof.attestationHash, proof.worker,
                         proof.validUntil)
    return Account.recover_message(encode_defunct(primitive=inner), signature=proof.signature)

#PRESUPPONE DI IMPLEMENTARE IN SOLIDITY : CORE, EXECPROOF, ATTESTATIONVERIFIERMOCK

"""
1. proof_digest() → COSTRUISCE L'IMPRONTA
Prende tutti i dati dell'esecuzione:
- ID dell'acquisto.
- Hash del risultato.
- Measurement.
- Hash dell'envelope e dell'attestazione.
- Worker.
- Scadenza.
Li codifica con ABI e calcola un hash Keccak-256.
In pratica: crea un'impronta digitale univoca dei dati che vogliamo firmare.

2. sign_proof() → FIRMA LA PROVA
1. Richiama proof_digest() per ottenere l'impronta.
2. Applica il prefisso EIP-191.
3. Firma il digest con la chiave privata del Worker.
4. Restituisce una ExecProof contenente dati e firma.
In pratica: il Worker si assume crittograficamente la responsabilità dei dati firmandoli con la propria chiave privata.


3. recover_signer() → VERIFICA CHI HA FIRMATO
1. Ricostruisce il digest partendo dai dati della proof.
2. Applica nuovamente EIP-191.
3. Utilizza la firma per recuperare l'indirizzo Ethereum del firmatario.
In pratica: permette di verificare che la firma corrisponda ai dati ricevuti e di identificare chi l'ha prodotta.
"""
