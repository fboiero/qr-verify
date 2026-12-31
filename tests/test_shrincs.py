"""SHRINCS: verifier and test signer against the published vector fingerprints of BIP 363."""

import csv
import hashlib
import io
import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qrverify import shrincs  # noqa: E402
from qrverify.shrincs_signer import Key, named_key  # noqa: E402

INPUTS = json.loads((ROOT / "third_party" / "bip-0363" / "vector_inputs.json").read_text())


def fingerprint(header, rows):
    out = io.StringIO(newline="")
    csv.writer(out).writerows([header] + rows)
    return hashlib.sha256(out.getvalue().encode()).hexdigest()


def test_keygen_reproduces_the_published_fingerprint():
    rows = []
    for v in INPUTS["keygen"]:
        name = bytes.fromhex(v["seed"])
        seed = (hashlib.sha256(name + b"1").digest() + hashlib.sha256(name + b"2").digest())[:48]
        key = Key(seed, int(v["balanced"]), v["depth"])
        rows.append([seed.hex(), bytes([key.shape, key.depth]).hex(), key.seckey.hex(), key.pubkey.hex()])
    assert fingerprint(["seed", "structure", "seckey", "pubkey"], rows) == INPUTS["fingerprints"]["keygen"]


def test_signatures_reproduce_the_published_fingerprint_and_verify():
    keys, rows = {}, []
    for v in INPUTS["signatures_valid"]:
        sk = bytes.fromhex(v["seckey"])
        if sk not in keys:
            keys[sk] = Key(sk[:48], sk[64], sk[65])
            assert keys[sk].seckey == sk
        msg, ctx = bytes.fromhex(v["message"]), bytes.fromhex(v["ctx"])
        sig = keys[sk].sign(msg, v["state_ctr"], ctx)
        assert shrincs.verify(keys[sk].pubkey, msg, sig, ctx)
        counter = "" if v["state_ctr"] is None else v["state_ctr"]
        rows.append([sk.hex(), keys[sk].pubkey.hex(), msg.hex(), ctx.hex(), v["opt_rand"] or "", counter, sig.hex()])
    header = ["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"]
    assert fingerprint(header, rows) == INPUTS["fingerprints"]["signatures_valid"]


@pytest.mark.parametrize("counter", [0, 4, None])
def test_any_flipped_bit_is_rejected(counter):
    key, msg = named_key("shrincs a"), b"m" * 32
    sig = key.sign(msg, counter)
    assert shrincs.verify(key.pubkey, msg, sig)
    rng = random.Random(7)
    bits = list(range(200)) + rng.sample(range(200, 8 * len(sig)), 300)
    for bit in bits:
        bad = bytearray(sig)
        bad[bit // 8] ^= 1 << bit % 8
        assert not shrincs.verify(key.pubkey, msg, bytes(bad)), bit
    assert not shrincs.verify(key.pubkey, msg, sig + b"\x00")
    assert not shrincs.verify(key.pubkey, msg, sig[:-1])
    assert not shrincs.verify(key.pubkey, msg, sig, b"bitcoin1")
    assert not shrincs.verify(key.pubkey, b"n" * 32, sig)
    for i in range(48):
        pk = bytearray(key.pubkey)
        pk[i] ^= 1
        assert not shrincs.verify(bytes(pk), msg, sig)


def test_malformed_inputs_are_rejected():
    key = named_key("shrincs a")
    for sig in (b"", b"\xff", b"\xfe", bytes(548), b"\xff" + bytes(5776), b"\xfe" + bytes(547)):
        assert not shrincs.verify(key.pubkey, b"m", sig)
    assert not shrincs.verify(key.pubkey[:-1], b"m", key.sign(b"m", 0))
    assert not shrincs.verify(key.pubkey, b"m", key.sign(b"m", 0), b"c" * 256)
