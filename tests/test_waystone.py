"""Waystone vectors: verdicts, reproducibility, and one test per broken consensus rule."""

import functools
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qrverify import bip340, schnorr521, shrincs, wayscript, waystone, waystone_vectors  # noqa: E402
from qrverify.tx import Tx  # noqa: E402

FILE = ROOT / "vectors" / "waystone_p2mr_spending.json"
VECTORS = json.loads(FILE.read_text())["vectors"]
SOURCE = Path(waystone.__file__).read_text()
WAYSCRIPT_SOURCE = Path(wayscript.__file__).read_text()
SHRINCS_SOURCE = Path(shrincs.__file__).read_text()


@pytest.fixture(autouse=True, scope="module")
def cached_verifiers():
    """The mutants check the same signatures again and again, so remember the results."""
    with pytest.MonkeyPatch.context() as patch:
        for module in (bip340, schnorr521, shrincs):
            patch.setattr(module, "verify", functools.lru_cache(maxsize=None)(module.verify))
        yield


def test_vectors_agree():
    assert waystone_vectors.run(VECTORS) == []


def test_file_is_what_the_generator_writes():
    assert waystone_vectors.build() == VECTORS


# (rule, original code, broken code). Each one must change the verdict of some vector.
MUTANTS = [
    ("leaf version keeps the lowest bit", "leaf_version, path = control[0], control[1:]", "leaf_version, path = control[0] & 0xFE, control[1:]"),
    ("0xc0 is undefined", "if leaf_version != WAYSCRIPT_LEAF_VERSION:", "if leaf_version not in (0xC0, WAYSCRIPT_LEAF_VERSION):"),
    ("undefined versions succeed", "        return  # undefined leaf version, 0xc0 included", "        raise ValidationError('undefined leaf version')"),
    ("path of at most 128 nodes", "nodes > MAX_PATH_NODES", "nodes > 129"),
    ("path of 128 nodes allowed", "nodes > MAX_PATH_NODES", "nodes > 127"),
    ("control block is 1 + 32m bytes", "if not control or rest or", "if not control or"),
    ("Merkle root is compared", "if k != spk[2:]:", "if False:"),
    ("annex is removed", "    if input_annex(spk, witness) is not None:\n        stack.pop()", "    pass"),
    ("two elements are required", "    if len(stack) < 2:\n        raise ValidationError(\"fewer than two witness elements\")", "    if len(stack) < 2:\n        return"),
    ("0x00 is an unknown key type", "    if key_type == 0 or key_type &", "    if key_type == 0:\n        raise ValidationError('key type 0')\n    if key_type &"),
    ("undefined bits make a type unknown", "key_type & ~(SECP256K1 | SECP521R1 | SHRINCS):", "False:"),
    ("unknown key types succeed", "            return  # unknown key type", "            raise ValidationError('unknown key type')"),
    ("key data has an exact size", "if len(key_data) != sum(KEY_SIZE[c] for c in components):", "if len(key_data) < 32:"),
    ("key data is not too long", "if len(key_data) != sum(KEY_SIZE[c] for c in components):", "if len(key_data) < sum(KEY_SIZE[c] for c in components):"),
    ("hash type 0x00 is rejected", "HASH_TYPES = {0x01,", "HASH_TYPES = {0x00, 0x01,"),
    ("SIGHASH_SINGLE needs its output", "        if hash_type & 3 == 3 and self.index >= len(self.tx.vout):\n            raise ValidationError(\"SIGHASH_SINGLE without matching output\")", "        if hash_type & 3 == 3 and self.index >= len(self.tx.vout):\n            return"),
    ("signature is not too long", "(len(body) > fixed and SHRINCS not in components)", "False"),
    ("signatures are verified", "            if not ok:", "            if False:"),
    ("secp256k1 component is verified", "ok = bip340.verify(m, pk, sig_c) if", "ok = True if"),
    ("secp521r1 component is verified", "else schnorr521.verify(pk, m, sig_c)", "else True"),
    ("the second component commits to the first", 'm = tagged_hash("TapCombine", m + sig_c)', "pass"),
    ("component order", "return [c for c in (SECP256K1, SECP521R1, SHRINCS)", "return [c for c in (SECP521R1, SECP256K1, SHRINCS)"),
    ("secp521r1 costs 131", "SECP521R1: 131}  # SHRINCS costs", "SECP521R1: 130}  # SHRINCS costs"),
    ("secp521r1 costs no more than 131", "SECP521R1: 131}  # SHRINCS costs", "SECP521R1: 132}  # SHRINCS costs"),
    ("a hybrid costs the sum", "cost = sum(COST.get(c, 0) for c in components)", "cost = max([COST.get(c, 0) for c in components] or [0])"),
    ("SHRINCS component is verified", "ok = shrincs.verify(pk, m, sig_c)", "ok = True"),
    ("SHRINCS costs its size", "cost += len(sig) - 1 - fixed", "cost += len(sig) - 2 - fixed"),
    ("SHRINCS costs no more than its size", "cost += len(sig) - 1 - fixed", "cost += len(sig) - fixed"),
    ("SHRINCS is the last component", "return [c for c in (SECP256K1, SECP521R1, SHRINCS)", "return [c for c in (SHRINCS, SECP256K1, SECP521R1)"),
    ("epoch 0x01", 'm = b"\\x01" + bytes([hash_type])', 'm = b"\\x00" + bytes([hash_type])'),
    ("message commits to the path", 'tagged_hash("TapLeafPath", leaf_hash + merkle_path)', 'tagged_hash("TapLeafPath", leaf_hash)'),
    ("message commits to the key", "return m + pubkey +", 'return m + b"\\x00" +'),
    ("message commits to all annexes", 'm += sha256(b"".join(ser_bytes(a or b"") for a in annexes))', 'm += sha256(b"".join(ser_bytes((a or b"") if n == index else b"") for n, a in enumerate(annexes)))'),
    ("only P2MR inputs have an annex", "    if is_p2mr(script_pubkey) and len(witness)", "    if len(witness)"),
    ("the annex 0x50 is not an absent annex", "bytes([2 + (annex is not None)])", "bytes([2 + (annex is not None and len(annex) > 1)])"),
    ("ANYONECANPAY leaves out other annexes", "    if not acp:\n", '    if acp:\n        m += sha256(b"".join(ser_bytes(a or b"") for a in annexes))\n    if not acp:\n'),
    ("no extra 50 budget units", "    budget = len(compact_size", "    budget = 50 + len(compact_size"),
    ("budget counts the annex", "sum(len(ser_bytes(e)) for e in witness)", "sum(len(ser_bytes(e)) for e in stack + [script, control])"),
    ("budget may reach zero", "        if self.budget < 0:", "        if self.budget <= 0:"),
]

# The same for the interpreter, qrverify/wayscript.py.
WAYSCRIPT_MUTANTS = [
    ("initial elements up to 6,000 bytes", "MAX_INITIAL_ELEMENT_SIZE = 6000", "MAX_INITIAL_ELEMENT_SIZE = 5999"),
    ("no element over 6,000 bytes", "MAX_INITIAL_ELEMENT_SIZE = 6000", "MAX_INITIAL_ELEMENT_SIZE = 6001"),
    ("BIP 342 initial element limit replaced", "MAX_INITIAL_ELEMENT_SIZE = 6000", "MAX_INITIAL_ELEMENT_SIZE = 520"),
    ("pushes stay at 520 bytes", "len(data) > MAX_PUSH_SIZE:", "len(data) > MAX_INITIAL_ELEMENT_SIZE:"),
    ("large elements are not copied", "stack.append(small(stack[-1]))", "stack.append(stack[-1])"),
    ("520 bytes is not large", "if len(e) > MAX_PUSH_SIZE:", "if len(e) >= MAX_PUSH_SIZE:"),
    ("large elements are not read", "verify(_cast_to_bool(small(stack.pop())))", "verify(_cast_to_bool(stack.pop()))"),
    ("OP_SIZE reads large elements", "_encode_num(len(stack[-1]))", "_encode_num(len(small(stack[-1])))"),
    ("large elements may be dropped", "elif op == DROP:\n            need(1)\n            stack.pop()", "elif op == DROP:\n            need(1)\n            small(stack.pop())"),
    ("large elements may be moved", "stack[-2:] = [stack[-1], stack[-2]]", "stack[-2:] = [small(stack[-1]), small(stack[-2])]"),
    ("final check may read a large element", "if not _cast_to_bool(stack[0]):", "if not _cast_to_bool(small(stack[0])):"),
    ("exactly one element is left", "if len(stack) != 1:", "if len(stack) < 1:"),
    ("the last element is true", "    if not _cast_to_bool(stack[0]):", "    if False:"),
    ("empty public keys fail", "            if not pubkey:\n                raise ValidationError(\"empty public key\")", "            if not pubkey:\n                pubkey = bytes([4])"),
    ("OP_2DROP drops large elements", "del stack[-2:]", "[small(e) for e in stack[-2:]]; del stack[-2:]"),
    ("OP_NIP drops large elements", "del stack[-2]\n", "small(stack.pop(-2))\n"),
    ("OP_ROT moves large elements", "stack.append(stack.pop(-3))", "stack.append(small(stack.pop(-3)))"),
    ("OP_2SWAP moves large elements", "stack[-4:] = stack[-2:] + stack[-4:-2]", "stack[-4:] = [small(e) for e in stack[-2:] + stack[-4:-2]]"),
    ("OP_2ROT moves large elements", "stack[-6:] = stack[-4:] + stack[-6:-4]", "stack[-6:] = [small(e) for e in stack[-4:] + stack[-6:-4]]"),
    ("OP_ROLL moves large elements", "stack.append(stack.pop(-n - 1))", "stack.append(small(stack.pop(-n - 1)))"),
    ("OP_TOALTSTACK moves large elements", "alt.append(stack.pop())", "alt.append(small(stack.pop()))"),
    ("OP_TUCK copies the top element", "stack.insert(-2, small(stack[-1]))", "stack.insert(-2, stack[-1])"),
    ("OP_TUCK does not read the second element", "stack.insert(-2, small(stack[-1]))", "small(stack[-2]); stack.insert(-2, small(stack[-1]))"),
    ("OP_OVER copies the second element", "stack.append(small(stack[-2]))", "stack.append(stack[-2])"),
    ("OP_OVER does not read the top element", "stack.append(small(stack[-2]))", "small(stack[-1]); stack.append(small(stack[-2]))"),
    ("OP_2OVER copies two elements", "stack += [small(e) for e in stack[-4:-2]]", "stack += stack[-4:-2]"),
    ("OP_2OVER copies the third element", "stack += [small(e) for e in stack[-4:-2]]", "small(stack[-4]); stack += stack[-4:-2]"),
    ("OP_2OVER copies the fourth element", "stack += [small(e) for e in stack[-4:-2]]", "small(stack[-3]); stack += stack[-4:-2]"),
    ("OP_2OVER does not read the top elements", "stack += [small(e) for e in stack[-4:-2]]", "[small(e) for e in stack[-4:]]; stack += stack[-4:-2]"),
    ("OP_PICK copies an element", "stack.append(small(stack[-n - 1]))", "stack.append(stack[-n - 1])"),
    ("OP_PICK reads only the copied element", "stack.append(small(stack[-n - 1]))", "[small(e) for e in stack[-n - 1:]]; stack.append(stack[-n - 1])"),
    ("OP_2DUP copies two elements", "stack += [small(e) for e in stack[-2:]]", "stack += stack[-2:]"),
    ("OP_3DUP copies three elements", "stack += [small(e) for e in stack[-3:]]", "stack += stack[-3:]"),
    ("OP_IFDUP reads a large element", "if _cast_to_bool(small(stack[-1])):", "if _cast_to_bool(stack[-1]):"),
    ("OP_IFDUP reads a false large element", "if _cast_to_bool(small(stack[-1])):", "if _cast_to_bool(stack[-1]) and small(stack[-1]):"),
    ("OP_IF reads its operand", "condition = small(stack.pop())", "condition = stack.pop()[:1]"),
    ("OP_EQUAL reads the top element", "same = small(stack.pop()) == small(stack.pop())", "same = stack.pop() == small(stack.pop())"),
    ("OP_EQUAL reads the second element", "same = small(stack.pop()) == small(stack.pop())", "same = small(stack.pop()) == stack.pop()"),
    ("hashes read their operand", "HASHES[op](small(stack.pop()))", "HASHES[op](stack.pop())"),
    ("the rule is for executed opcodes", "if not live and not IF <= op <= ENDIF:", "if not live and op == DUP:\n            small(stack[-1])\n        if not live and not IF <= op <= ENDIF:"),
    ("signature opcodes read large public keys", "pubkey = stack.pop()", "pubkey = small(stack.pop())"),
    ("signature opcodes read large signatures", "            sig = stack.pop()", "            sig = small(stack.pop())"),
    ("numbers have at most four bytes", "max_size: int = 4", "max_size: int = 5"),
    ("numbers may have four bytes", "max_size: int = 4", "max_size: int = 3"),
    ("locktimes have at most five bytes", "number(stack[-1], 5), ctx.tx, ctx.index)\n        elif", "number(stack[-1], 6), ctx.tx, ctx.index)\n        elif"),
    ("minimal OP_IF arguments", "            if condition not in", "            if False and condition not in"),
    ("OP_NOTIF is the inverse", "(condition == b\"\\x01\") == (op == IF)", "condition == b\"\\x01\""),
    ("OP_ELSE switches", "branches[-1] = not branches[-1]", "branches[-1] = False"),
    ("nested conditionals", "live = all(branches)", "live = not branches or branches[-1]"),
    ("conditionals are balanced", "    if branches:\n        raise", "    if False:\n        raise"),
    ("OP_VERIF fails when it does not run", "if not live and not IF <= op <= ENDIF:", "if not live and (op in (VERIF, VERNOTIF) or not IF <= op <= ENDIF):"),
    ("push limit in branches that do not run", "if data is not None and len(data) > MAX_PUSH_SIZE:", "if data is not None and all(branches) and len(data) > MAX_PUSH_SIZE:"),
    ("OP_CHECKMULTISIG fails", "raise ValidationError(\"OP_CHECKMULTISIG is disabled\")", "stack.clear()"),
    ("OP_SUCCESS before anything else", "    if has_op_success(script):\n        return", "    pass"),
    ("OP_SUCCESS is not looked for in pushes", "            i += op\n", "            pass\n"),
    ("OP_CODESEPARATOR is committed", "codesep = position", "pass"),
    ("the last OP_CODESEPARATOR counts", "codesep = position", "codesep = min(codesep, position)"),
    ("positions count opcodes", "codesep = position", "codesep = position + 1"),
    ("the alternate stack counts for the limit", "len(stack) + len(alt) > MAX_STACK_SIZE", "len(stack) > MAX_STACK_SIZE"),
    ("1,000 elements are allowed", "len(stack) + len(alt) > MAX_STACK_SIZE", "len(stack) + len(alt) >= MAX_STACK_SIZE"),
    ("heights and times are not compared", "if (want < 500_000_000) != (tx.locktime < 500_000_000) or want > tx.locktime:", "if want > tx.locktime:"),
    ("nLockTime is compared", "or want > tx.locktime:", ":"),
    ("a final input turns nLockTime off", "if tx.vin[index].sequence == 0xFFFFFFFF:", "if False:"),
    ("bit 31 of the operand turns OP_CSV off", "    if want & 1 << 31:\n        return\n", ""),
    ("bit 31 of nSequence", "or have & 1 << 31:", ":"),
    ("OP_CSV needs version 2", "tx.version & 0xFFFFFFFF < 2 or", "False or"),
    ("blocks and times are not compared", "(want ^ have) & 1 << 22 or", ""),
    ("nSequence is compared", "or want & 0xFFFF > have & 0xFFFF:", ":"),
    ("OP_CSV compares 16 bits", "want & 0xFFFF > have & 0xFFFF", "want > have"),
    ("OP_WITHIN includes the lower bound", "low <= x < high", "low < x < high"),
    ("OP_WITHIN excludes the upper bound", "low <= x < high", "low <= x <= high"),
    ("numbers have a sign", "return n if not e or not e[-1] & 0x80 else", "return n if True else"),
    ("OP_CLTV rejects negative numbers", "\"\"\"BIP 65.\"\"\"\n    if want < 0:", "\"\"\"BIP 65.\"\"\"\n    if False:"),
    ("OP_CSV rejects negative numbers", "\"\"\"BIP 112.\"\"\"\n    if want < 0:", "\"\"\"BIP 112.\"\"\"\n    if False:"),
]


# The same for the SHRINCS verifier. The rules of its hash functions are left to test_shrincs.py.
SHRINCS_MUTANTS = [
    ("context is bitcoin0", 'CTX_WAYSCRIPT = b"bitcoin0"', 'CTX_WAYSCRIPT = b""'),
    ("digits add up to 240", "if sum(digits) != SF_DIGIT_SUM:", "if False:"),
    ("leaf index in range", "if index >> depth:", "if False:"),
    ("index field of at most 4 bytes", "min(depth, SF_INDEX_BITS)", "depth"),
    ("index field grows with the depth", "(min(depth, SF_INDEX_BITS) + 7) // 8", "1"),
    ("stateful size is exact", "if len(sig) != 1 + N + index_size + 2 + N * (SF_CHAINS + depth):", "if len(sig) < 1 + N + index_size + 2 + N * (SF_CHAINS + depth):"),
    ("stateless size is exact", "if len(sig) != SL_SIZE:", "if len(sig) < SL_SIZE:"),
    ("stateful path binds the stateless root", "ctx + pk[16:32] + msg", "ctx + msg"),
    ("stateless path binds the stateful root", "ctx + pk[32:48] + msg", "ctx + msg"),
    ("stateful root is compared", "return root == pk[32:48]", "return True"),
    ("stateless root is compared", "return node == pk[16:32]", "return True"),
    ("0xff selects the stateless path", "if sig[0] == SF_ROOT_HEIGHT:", "if False:"),
    ("Merkle direction", "sibling + node if index & 1 else node + sibling", "node + sibling"),
]


def load(source, name):
    module = types.ModuleType(name)
    module.__package__ = "qrverify"
    exec(compile(source, name, "exec"), module.__dict__)
    return module


@pytest.mark.parametrize("rule,old,new", MUTANTS, ids=[m[0] for m in MUTANTS])
def test_vectors_catch_a_broken_rule(rule, old, new):
    assert SOURCE.count(old) == 1, "the mutant no longer applies"
    assert_caught(load(SOURCE.replace(old, new), "waystone_mutant"), rule, VECTORS)


@pytest.mark.parametrize("rule,old,new", WAYSCRIPT_MUTANTS, ids=[m[0] for m in WAYSCRIPT_MUTANTS])
def test_vectors_catch_a_broken_wayscript_rule(rule, old, new):
    assert WAYSCRIPT_SOURCE.count(old) == 1, "the mutant no longer applies"
    mutant = load(SOURCE, "waystone_mutant")
    mutant.wayscript = load(WAYSCRIPT_SOURCE.replace(old, new), "wayscript_mutant")
    assert_caught(mutant, rule, VECTORS)


@pytest.mark.parametrize("op", sorted({**wayscript.UNARY, **wayscript.BINARY, **wayscript.HASHES}))
def test_vectors_catch_a_wrong_result(op):
    """Break one arithmetic or hash opcode: it returns the result of the next one in its table."""
    table = next(name for name in ("UNARY", "BINARY", "HASHES") if op in getattr(wayscript, name))
    mutant = load(SOURCE, "waystone_mutant")
    mutant.wayscript = load(WAYSCRIPT_SOURCE, "wayscript_mutant")
    codes = sorted(getattr(mutant.wayscript, table))
    if op == 0x9C:
        codes.remove(0x9D)  # OP_NUMEQUAL and OP_NUMEQUALVERIFY compute the same
    other = codes[(codes.index(op) + 1) % len(codes)]
    getattr(mutant.wayscript, table)[op] = getattr(wayscript, table)[other]
    assert_caught(mutant, f"opcode 0x{op:02x}", VECTORS)


def test_ripemd160():
    # Test vectors published with the hash function.
    for data, digest in (
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (b"1234567890" * 8, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    ):
        assert wayscript.ripemd160(data).hex() == digest


@pytest.mark.parametrize("rule,old,new", SHRINCS_MUTANTS, ids=[m[0] for m in SHRINCS_MUTANTS])
def test_vectors_catch_a_broken_shrincs_rule(rule, old, new):
    assert SHRINCS_SOURCE.count(old) == 1, "the mutant no longer applies"
    mutant = load(SOURCE, "waystone_mutant")
    mutant.shrincs = load(SHRINCS_SOURCE.replace(old, new), "shrincs_mutant")
    assert_caught(mutant, rule, [v for v in VECTORS if "shrincs" in v["id"] or "hybrid_4" in v["id"]])


def assert_caught(mutant, rule, vectors):
    for v in vectors:
        tx = waystone_vectors.Tx.parse(bytes.fromhex(v["tx"]))
        prevouts = [(p["amountSats"], bytes.fromhex(p["scriptPubKey"])) for p in v["prevouts"]]
        try:
            mutant.validate_input(tx, v["txinIndex"], prevouts)
            valid = True
        except (mutant.ValidationError, IndexError):
            valid = False
        if valid != v["valid"]:
            return
    pytest.fail(f"no vector changes its verdict when this rule is broken: {rule}")


def bip360_c1_spends():
    data = json.loads((ROOT / "third_party" / "bip-0360" / "p2mr_spending.json").read_text())
    for group in data["scriptPathSpending"]:
        raw = bytes.fromhex(group["auxiliary"]["fullySignedTx"])
        prevouts = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in group["given"]["utxosSpent"]]
        for entry in group["inputSpending"]:
            index = entry["given"]["txinIndex"]
            tx = waystone_vectors.Tx.parse(raw)
            witness = list(tx.vin[index].witness)
            if witness[-1][:1] == b"\x50":
                witness.pop()
            if witness[-1][0] == 0xC1:
                yield tx, index, prevouts, witness


def test_bip360_spends_are_invalid_under_waystone():
    """BIP-360 sets the low bit of the control byte; Waystone hashes the whole byte."""
    seen = 0
    for tx, index, prevouts, _ in bip360_c1_spends():
        with pytest.raises(waystone.ValidationError, match="witness program mismatch"):
            waystone.validate_input(tx, index, prevouts)
        seen += 1
    assert seen == 10


def test_bip360_outputs_need_no_signature_under_waystone():
    """Leaf version 0xc0 is undefined in Waystone, so revealing the leaf is enough."""
    seen = 0
    for tx, index, prevouts, witness in bip360_c1_spends():
        script, control = witness[-2:]
        tx.vin[index].witness = [script, b"\xc0" + control[1:]]
        waystone.validate_input(tx, index, prevouts)
        seen += 1
    assert seen == 10


def test_witness_format_with_no_witness_is_rejected():
    """BIP 144: a transaction whose witnesses are all empty must use the original format."""
    raw = bytes.fromhex(
        "02000000000101d78546eb2bde7b107b1c04d723de428940e0b8983e917cc0f08cc6f91c31060f0000000000"
        "fdffffff01905f01000000000016001430303030303030303030303030303030303030300000000000"
    )
    with pytest.raises(ValueError, match="superfluous witness record"):
        Tx.parse(raw)


def test_empty_witness_vector_uses_the_original_format():
    vectors = json.loads((ROOT / "vectors" / "waystone_p2mr_spending.json").read_text())["vectors"]
    v = next(v for v in vectors if v["id"] == "p2mr_empty_witness")
    raw = bytes.fromhex(v["tx"])
    assert raw[4:6] != b"\x00\x01"
    assert Tx.parse(raw).vin[0].witness == []
