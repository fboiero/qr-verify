"""Random scripts: the interpreter against python-bitcoinlib (pip install python-bitcoinlib)."""

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
pytest.importorskip("bitcoin.core.scripteval")

from bitcoin.core import CMutableTransaction, CTxIn, CTxOut  # noqa: E402
from bitcoin.core.script import CScript  # noqa: E402
from bitcoin.core.scripteval import EvalScript, EvalScriptError  # noqa: E402

from qrverify import wayscript  # noqa: E402
from qrverify.wayscript_cases import asm, num  # noqa: E402

WITHIN = 0xA5  # left out: that library pushes 00 for false, and Bitcoin Core an empty element
OPCODES = [
    op
    for op in (*range(0x61, 0x7E), 0x82, 0x87, 0x88, *wayscript.UNARY, *wayscript.BINARY, *wayscript.HASHES, 0xB0, 0xB3)
    if op not in (0x62, 0x65, 0x66, 0x6A, WITHIN)
]


def element(rng):
    kind = rng.random()
    if kind < 0.6:
        return num(rng.randint(-3, 6))
    if kind < 0.8:
        return num(rng.choice([127, 128, 255, -255, 2**31 - 1, 1 - 2**31, 2**31]))
    return rng.randbytes(rng.randint(0, 6))


def test_random_scripts_agree_with_bitcoinlib():
    rng = random.Random(20261231)
    tx = CMutableTransaction([CTxIn()], [CTxOut()])
    succeeded = failed = 0
    for _ in range(20_000):
        stack = [element(rng) for _ in range(rng.randint(0, 8))]
        script = b"".join(
            asm(element(rng)) if rng.random() < 0.35 else bytes([rng.choice(OPCODES)]) for _ in range(rng.randint(1, 9))
        )
        try:
            ours, error = wayscript.run(script, stack, None), None
        except wayscript.ValidationError as e:
            ours, error = None, str(e)
        if error == "OP_IF argument must be empty or 0x01":
            continue  # a rule of BIP 342 that the library does not have
        theirs = list(stack)
        try:
            EvalScript(theirs, CScript(script), tx, 0)
        except EvalScriptError:
            theirs = None
        assert ours == theirs, (script.hex(), [e.hex() for e in stack], error)
        succeeded, failed = succeeded + (ours is not None), failed + (ours is None)
    assert min(succeeded, failed) > 5_000
