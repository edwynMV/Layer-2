#todo

"""Test del simulatore TEE.  Uso:  pytest -q test_tee.py   (oppure python test_tee.py)
Immagine piccola e chiave Paillier da 512 bit per essere veloci."""
import json
import time

import numpy as np
import pytest
from eth_account import Account
from eth_utils.crypto import keccak

import sys
from pathlib import Path

OFFCHAIN_DIR = Path(__file__).resolve().parents[1]
IMG_PATH = OFFCHAIN_DIR / "item.png"
sys.path.insert(0, str(OFFCHAIN_DIR))
import ecies
import homomorphic as hom
import proof as pf
import tee as T
import watermark as wm

PID = keccak(b"acquisto-1")
CID = keccak(b"contenuto-1")
SIGNER_KEY = "0x" + "ab" * 32


def verify(domain, tee, pid, res_hash, p, now=None, allowed=None, signers=None):
    """Copia Python di AttestationVerifierMock._verify (misura, scadenza, ruolo)."""
    allowed = {tee.measurement} if allowed is None else allowed
    signers = {tee.worker} if signers is None else signers
    if p.measurement not in allowed or p.validUntil < (now or int(time.time())):
        return False
    return pf.recover_signer(domain, tee.chain_id, pid, res_hash, p) in signers


def res1(d):
    return pf.result_hash(["bytes32"] * 6, [d[k] for k in (
        "stateCipherHash", "stateDigest", "sellerTokenHash", "buyerTokenHash",
        "txPublicKeyHash", "attestationHash")])


def res2(d):
    return pf.result_hash(["bytes32"] * 5, [d[k] for k in (
        "licenseDigest", "watermarkCommitment", "arbitrationRef",
        "buyerDecryptKeyHash", "attestationHash")])


@pytest.fixture(scope="module")
def world():
    tee = T.TEESimulator(signer_key=SIGNER_KEY, master_secret=b"m" * 32, wm_bits=32)
    info = tee.deploy()
    x = wm.load_image(IMG_PATH, 16) 
    pub, priv = hom.keygen(512)
    b_sk, b_pub = ecies.new_keypair()
    s_sk, s_pub = ecies.new_keypair()
    req = ecies.encrypt_to(info["io_pub"], json.dumps(
        {"buyer_pub": b_pub.hex(), "paillier_n": str(pub.n), "content_id": CID.hex()}).encode(), PID)
    d1, p1, state, tok_b, tok_s = tee.phase_one(PID, req, s_pub)
    return dict(tee=tee, info=info, x=x, pub=pub, priv=priv, b_sk=b_sk, b_pub=b_pub,
                s_sk=s_sk, s_pub=s_pub, d1=d1, p1=p1, state=state, tok_b=tok_b, tok_s=tok_s)


def proofs(w, who_tok_b=None, who_tok_s=None):
    t = w["tee"]
    tb = ecies.decrypt_with(w["b_sk"], w["tok_b"], PID)
    ts = ecies.decrypt_with(w["s_sk"], w["tok_s"], PID)
    return (ecies.encrypt_to(t.io_pub, who_tok_b or tb, PID),
            ecies.encrypt_to(t.io_pub, who_tok_s or ts, PID))


def chain(w, status="Delivered"):
    return {"status": status, "stateCipherHash": w["d1"]["stateCipherHash"]}


def run2(w, **kw):
    enc = hom.encrypt_image(w["pub"], w["x"])
    bp, sp = kw.pop("proofs", None) or proofs(w)
    return w["tee"].phase_two(PID, kw.pop("state", w["state"]), bp, sp,
                              kw.pop("chain", chain(w)), enc, w["x"].shape, **kw)


def test_deploy_chiavi_stabili():
    a = T.TEESimulator(signer_key=SIGNER_KEY, master_secret=b"m" * 32)
    b = T.TEESimulator(signer_key=SIGNER_KEY, master_secret=b"m" * 32)
    assert a.io_pub == b.io_pub and a.worker == b.worker
    assert T.TEESimulator().io_pub != a.io_pub


def test_fase1_prova_valida(world):
    w = world
    assert verify(T.PHASE1, w["tee"], PID, res1(w["d1"]), w["p1"])
    assert not verify(T.PHASE1, w["tee"], PID, keccak(b"x"), w["p1"])


def test_fase1_token_solo_ai_destinatari(world):
    w = world
    assert ecies.decrypt_with(w["b_sk"], w["tok_b"], PID)
    with pytest.raises(Exception):
        ecies.decrypt_with(w["s_sk"], w["tok_b"], PID)       # il venditore non apre il token del compratore


def test_fase2_flusso_completo(world):
    w = world
    enc_w, d2, p2, seller_blob, buyer_blob = run2(w)
    assert verify(T.PHASE2, w["tee"], PID, res2(d2), p2)
    # compratore: decifra la sua copia, e' l'originale + un piccolo watermark
    y = wm.clip8(hom.decrypt_image(w["priv"], enc_w, w["x"].shape))
    assert wm.psnr(w["x"], y) > 30
    # il compratore legge la sua licenza
    lic = json.loads(ecies.decrypt_with(w["b_sk"], buyer_blob, PID))
    assert lic["license"] == "0x" + d2["licenseDigest"].hex()
    assert keccak(buyer_blob) == d2["buyerDecryptKeyHash"]
    # venditore: arbitrato su copia pirata JPEG
    rec = json.loads(ecies.decrypt_with(w["s_sk"], seller_blob, PID))
    ok, ber = T.arbitrate(rec, d2["watermarkCommitment"], wm.attack_jpeg(y, 90), w["x"])
    assert ok and ber < 0.1
    # innocente: l'originale non porta il watermark
    ok2, ber2 = T.arbitrate(rec, d2["watermarkCommitment"], w["x"], w["x"])
    assert ok2 and ber2 > 0.25


def test_fase2_deterministica_sullo_stesso_stato(world):
    """Stesso stato -> stesso watermark/impegno (utile se il TEE si riavvia)."""
    w = world
    d_a = run2(w)[1]
    t2 = T.TEESimulator(signer_key=SIGNER_KEY, master_secret=b"m" * 32)   # riavvio
    enc = hom.encrypt_image(w["pub"], w["x"])
    bp, sp = proofs(w)
    d_b = t2.phase_two(PID, w["state"], bp, sp, chain(w), enc, w["x"].shape)[1]
    assert d_a["watermarkCommitment"] == d_b["watermarkCommitment"]


def test_rifiuti_del_tee(world):
    w = world
    bad_state = bytearray(w["state"]); bad_state[-1] ^= 1
    with pytest.raises(T.TEEError):
        run2(w, state=bytes(bad_state))
    with pytest.raises(T.TEEError):
        run2(w, chain={**chain(w), "stateCipherHash": keccak(b"altro")})
    with pytest.raises(T.TEEError):
        run2(w, chain=chain(w, "Accepted"))
    bp, sp = proofs(w)
    wrong = ecies.encrypt_to(w["tee"].io_pub, json.dumps({"token": "123"}).encode(), PID)
    with pytest.raises(T.TEEError):
        run2(w, proofs=(wrong, sp))                           # compratore con token falso
    with pytest.raises(T.TEEError):
        run2(w, proofs=(bp, wrong))                           # venditore con token falso


def test_rifiuti_del_verifier(world):
    w = world
    t = w["tee"]
    _, d2, p2, _, _ = run2(w)
    r = res2(d2)
    assert not verify(T.PHASE2, t, PID, keccak(b"altro"), p2)       # risultato alterato
    assert not verify(T.PHASE2, t, PID, r, p2, allowed=set())       # misura non abilitata
    assert not verify(T.PHASE2, t, PID, r, p2, now=p2.validUntil + 1)  # scaduta
    assert not verify(T.PHASE1, t, PID, r, p2)                      # fase sbagliata
    assert not verify(T.PHASE2, t, PID, r, p2, signers={Account.create().address})
    assert not verify(T.PHASE2, t, keccak(b"altro-acquisto"), r, p2)  # replay su altro acquisto


def test_qim_richiede_contenuto_in_chiaro(world):
    w = world
    q = T.TEESimulator(signer_key=SIGNER_KEY, master_secret=b"m" * 32, method="QIM")
    info = q.deploy()
    req = ecies.encrypt_to(info["io_pub"], json.dumps(
        {"buyer_pub": w["b_pub"].hex(), "paillier_n": str(w["pub"].n), "content_id": CID.hex()}).encode(), PID)
    d1, _, st, tb, ts = q.phase_one(PID, req, w["s_pub"])
    enc = hom.encrypt_image(w["pub"], w["x"])
    bp = ecies.encrypt_to(q.io_pub, ecies.decrypt_with(w["b_sk"], tb, PID), PID)
    sp = ecies.encrypt_to(q.io_pub, ecies.decrypt_with(w["s_sk"], ts, PID), PID)
    ch = {"status": "Delivered", "stateCipherHash": d1["stateCipherHash"]}
    with pytest.raises(T.TEEError):
        q.phase_two(PID, st, bp, sp, ch, enc, w["x"].shape)
    enc_w, d2, *_ = q.phase_two(PID, st, bp, sp, ch, enc, w["x"].shape, x_plain=w["x"])
    y = wm.clip8(hom.decrypt_image(w["priv"], enc_w, w["x"].shape))
    assert wm.psnr(w["x"], y) > 30


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
