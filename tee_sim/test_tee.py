"""Test del simulatore. Il VerifierModel replica riga per riga AttestationVerifierMock."""
import os

import pytest
from eth_account import Account
from eth_utils import keccak

import ecies
from key_manager import KeyManager
from paillier import Paillier
from proof import PHASE1, PHASE2, recover_signer
from tee import (TEEError, TEESimulator, arbitration_ref, license_digest, make_buyer_proof,
                 make_seller_proof, watermark_commitment)

CHAIN_ID = 31337  # anvil
MEASUREMENT = keccak(b"sapphire/runtime/v1")
ORACLE = Account.create()
NOW = 1_800_000_000


class VerifierModel:
    """Come AttestationVerifierMock: misura ammessa, non scaduta, firmatario con SIGNER_ROLE."""
    def __init__(self, signers, measurements):
        self.signers, self.measurements = set(signers), set(measurements)

    def verify(self, domain, purchase_id, res_hash, proof, now=NOW):
        if proof.measurement not in self.measurements or proof.validUntil < now:
            return False
        try:
            signer = recover_signer(domain, CHAIN_ID, purchase_id, res_hash, proof)
        except Exception:
            return False
        return signer in self.signers


@pytest.fixture(scope="module")
def paillier():
    return Paillier(512)  # veloce nei test


@pytest.fixture
def env(paillier):
    tee = TEESimulator(ORACLE.key.hex(), CHAIN_ID, MEASUREMENT, KeyManager(), paillier,
                       clock=lambda: NOW)
    contract_id = keccak(b"watermark-contract")
    dep = tee.deploy(contract_id)
    verifier = VerifierModel({ORACLE.address}, {MEASUREMENT})
    buyer_sk, buyer_pk = ecies.new_keypair()
    seller_sk, seller_pk = ecies.new_keypair()
    return dict(tee=tee, cid=contract_id, dep=dep, verifier=verifier, pid=keccak(b"purchase-1"),
                buyer_sk=buyer_sk, buyer_pk=buyer_pk, seller_sk=seller_sk, seller_pk=seller_pk)


def run_phase_one(e):
    return e["tee"].phase_one(e["pid"], e["cid"], e["buyer_pk"], e["seller_pk"],
                              onchain={"buyerOutputKeyHash": keccak(e["buyer_pk"])})


def test_deploy_publishes_key_and_commitment(env):
    d = env["dep"]
    assert len(d["publicKey"]) == 32 and len(d["stateCommitment"]) == 32
    assert d["publicKey"] == env["tee"].public_key(env["cid"])


def test_phase_one_proof_is_accepted_by_verifier(env):
    r = run_phase_one(env)
    assert env["verifier"].verify(PHASE1, env["pid"], r.data.result_hash(), r.proof)
    assert r.proof.worker == ORACLE.address


def test_phase_one_proof_rejected_if_data_or_domain_changed(env):
    r = run_phase_one(env)
    v = env["verifier"]
    other = r.data.result_hash()[::-1]
    assert not v.verify(PHASE1, env["pid"], other, r.proof)                 # risultato diverso
    assert not v.verify(PHASE2, env["pid"], r.data.result_hash(), r.proof)  # dominio sbagliato
    assert not v.verify(PHASE1, keccak(b"altro"), r.data.result_hash(), r.proof)  # altro acquisto


def test_expired_proof_and_unknown_measurement_rejected(env):
    r = run_phase_one(env)
    v = env["verifier"]
    assert not v.verify(PHASE1, env["pid"], r.data.result_hash(), r.proof, now=NOW + 3601)
    v2 = VerifierModel({ORACLE.address}, set())
    assert not v2.verify(PHASE1, env["pid"], r.data.result_hash(), r.proof)


def test_wrong_signer_rejected(env):
    r = run_phase_one(env)
    v = VerifierModel({Account.create().address}, {MEASUREMENT})
    assert not v.verify(PHASE1, env["pid"], r.data.result_hash(), r.proof)


def test_tokens_hash_matches_blobs_and_decrypt(env):
    r = run_phase_one(env)
    from eth_utils import keccak as k
    assert k(r.buyer_token_blob) == r.data.buyerTokenHash
    assert k(r.seller_token_blob) == r.data.sellerTokenHash
    bt = ecies.decrypt_with(env["buyer_sk"], r.buyer_token_blob, env["pid"] + b"B")
    st = ecies.decrypt_with(env["seller_sk"], r.seller_token_blob, env["pid"] + b"S")
    assert bt != st and bt[16:] == st[16:]  # stesso token omomorfo, prefissi diversi
    # un terzo non può leggere i token
    other_sk, _ = ecies.new_keypair()
    with pytest.raises(Exception):
        ecies.decrypt_with(other_sk, r.buyer_token_blob, env["pid"] + b"B")


def test_phase_one_rejects_wrong_buyer_key_and_replay(env):
    with pytest.raises(TEEError):
        env["tee"].phase_one(env["pid"], env["cid"], env["buyer_pk"], env["seller_pk"],
                             onchain={"buyerOutputKeyHash": keccak(b"x")})
    run_phase_one(env)
    with pytest.raises(TEEError):
        run_phase_one(env)


def full_flow(e, watermark=b"\x01\x00\x01\x01" * 8, wm_cipher_hash=None):
    r1 = run_phase_one(e)
    pub = e["tee"].public_key(e["cid"])
    bt = ecies.decrypt_with(e["buyer_sk"], r1.buyer_token_blob, e["pid"] + b"B")
    st = ecies.decrypt_with(e["seller_sk"], r1.seller_token_blob, e["pid"] + b"S")
    wm_cipher_hash = wm_cipher_hash or keccak(b"copia-cifrata")
    decrypt_material = os.urandom(32)
    bp = make_buyer_proof(pub, e["pid"], bt)
    sp = make_seller_proof(pub, e["pid"], st, watermark, wm_cipher_hash, decrypt_material)
    r2 = e["tee"].phase_two(e["pid"], e["cid"], bp, sp, onchain={
        "phaseOne": {"stateDigest": r1.data.stateDigest, "sellerTokenHash": r1.data.sellerTokenHash,
                     "buyerTokenHash": r1.data.buyerTokenHash, "stateCipherHash": r1.data.stateCipherHash},
        "watermarkedCipherHash": wm_cipher_hash})
    return r1, r2, watermark, wm_cipher_hash, decrypt_material


def test_full_flow_proof_license_and_buyer_key(env):
    r1, r2, wm, wch, dm = full_flow(env)
    assert env["verifier"].verify(PHASE2, env["pid"], r2.data.result_hash(), r2.proof)
    assert r2.data.licenseDigest == license_digest(
        env["pid"], r1.data.stateDigest, r1.data.buyerTokenHash, r1.data.sellerTokenHash, wch)
    assert r2.data.arbitrationRef == arbitration_ref(wm)
    assert r2.data.buyerDecryptKeyHash == keccak(dm)
    assert ecies.decrypt_with(env["buyer_sk"], r2.buyer_key_blob, env["pid"] + b"K") == dm


def test_seller_can_open_watermark_commitment(env):
    import json
    _, r2, wm, _, _ = full_flow(env)
    salt = bytes.fromhex(json.loads(
        ecies.decrypt_with(env["seller_sk"], r2.seller_receipt_blob, env["pid"] + b"R"))["salt"])
    assert watermark_commitment(wm, salt) == r2.data.watermarkCommitment
    assert watermark_commitment(wm + b"\x00", salt) != r2.data.watermarkCommitment


def test_phase_two_rejects_bad_token_tampered_chain_and_replay(env):
    r1 = run_phase_one(env)
    pub = env["tee"].public_key(env["cid"])
    bt = ecies.decrypt_with(env["buyer_sk"], r1.buyer_token_blob, env["pid"] + b"B")
    st = ecies.decrypt_with(env["seller_sk"], r1.seller_token_blob, env["pid"] + b"S")
    wch = keccak(b"c")
    good_s = make_seller_proof(pub, env["pid"], st, b"\x01", wch, b"k" * 32)
    chain = {"phaseOne": {"stateDigest": r1.data.stateDigest, "sellerTokenHash": r1.data.sellerTokenHash,
                          "buyerTokenHash": r1.data.buyerTokenHash, "stateCipherHash": r1.data.stateCipherHash},
             "watermarkedCipherHash": wch}
    # token del buyer sbagliato
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"],
                             make_buyer_proof(pub, env["pid"], b"\x00" * len(bt)), good_s, chain)
    # token buyer e seller scambiati
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"], make_buyer_proof(pub, env["pid"], st), good_s, chain)
    # hash on-chain manomesso
    bad = dict(chain, phaseOne=dict(chain["phaseOne"], sellerTokenHash=keccak(b"x")))
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"], make_buyer_proof(pub, env["pid"], bt), good_s, bad)
    # copia consegnata diversa da quella on-chain
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"], make_buyer_proof(pub, env["pid"], bt), good_s,
                             dict(chain, watermarkedCipherHash=keccak(b"altra")))
    # tutto ok una volta, poi replay rifiutato
    ok_b = make_buyer_proof(pub, env["pid"], bt)
    env["tee"].phase_two(env["pid"], env["cid"], ok_b, good_s, chain)
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"], ok_b, good_s, chain)


def test_phase_two_without_phase_one(env):
    with pytest.raises(TEEError):
        env["tee"].phase_two(env["pid"], env["cid"], b"", b"")


def test_homomorphic_token_decrypts_to_nonce(env, paillier):
    """Il token è davvero Paillier(nonce): chi ha la chiave privata lo apre."""
    import json
    r1 = run_phase_one(env)
    st = ecies.decrypt_with(env["seller_sk"], r1.seller_token_blob, env["pid"] + b"S")
    token = int.from_bytes(st[16:], "big")
    nonce = paillier.decrypt(token)
    state = json.loads(ecies.unseal(env["tee"].km.state_key(env["cid"]), r1.state_cipher, env["pid"]))
    assert nonce == state["nonce"]


def test_restart_with_same_key_manager_keeps_keys():
    km = KeyManager(b"m" * 32)
    cid = keccak(b"c")
    t1 = TEESimulator(ORACLE.key.hex(), CHAIN_ID, MEASUREMENT, km, Paillier(512))
    t2 = TEESimulator(ORACLE.key.hex(), CHAIN_ID, MEASUREMENT, KeyManager(b"m" * 32), Paillier(512))
    assert t1.deploy(cid)["publicKey"] == t2.deploy(cid)["publicKey"]
