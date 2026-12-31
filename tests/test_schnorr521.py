"""secp521r1 Schnorr: verifier and test signer against the vectors of the draft BIP."""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qrverify import schnorr521, waystone_vectors  # noqa: E402

DIR = ROOT / "third_party" / "bip-schnorr-secp521r1"


def rows(name):
    with open(DIR / name, newline="") as f:
        return list(csv.DictReader(f))


def test_official_verification_vectors():
    seen = {"TRUE": 0, "FALSE": 0}
    for r in rows("test-vectors.csv"):
        want = r["verification result"]
        if not want:
            continue  # signing failures: this module does not sign
        got = schnorr521.verify(*(bytes.fromhex(r[c]) for c in ("public key", "message", "signature")))
        assert got == (want == "TRUE"), r["index"]
        seen[want] += 1
    assert seen == {"TRUE": 67, "FALSE": 24}


def test_official_point_vectors():
    checked = rows("point-test-vectors.csv")
    assert checked
    for r in checked:
        want = (int(r["X"], 16), int(r["Y"], 16)) if r["X"] else None
        assert schnorr521.point_from_bytes(bytes.fromhex(r["encoded point"])) == want, r["index"]


def test_vector_signer_matches_the_official_signatures():
    seen = 0
    for r in rows("test-vectors.csv"):
        if r["cXOF"] == "xSHA256" and r["verification result"] == "TRUE":
            sk = bytes.fromhex(r["secret key"])
            d = int.from_bytes(bytes([sk[0] >> 2 & 1]) + sk[1:], "big")
            sig = waystone_vectors.sign521(d, bytes.fromhex(r["message"]), bytes.fromhex(r["aux_rand"]))
            assert waystone_vectors.pub521(d) == bytes.fromhex(r["public key"])
            assert sig == bytes.fromhex(r["signature"]), r["index"]
            seen += 1
    assert seen == 22
