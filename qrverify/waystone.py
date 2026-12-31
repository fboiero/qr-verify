"""Executable specification of Waystone P2MR spends, with a Wayscript subset.

Written from the text of three drafts published on 30 December 2026:

- BIP Waystone, https://github.com/BitcoinWaystone/bips/pull/2 (e656aaba)
- BIP Wayscript, https://github.com/BitcoinWaystone/bips/pull/1 (4e627caf)
- BIP Schnorr Signatures for secp521r1, https://github.com/BitcoinWaystone/bips/pull/3 (32ad5511)

The P2MR layer is complete: witness shape, annex, control block, Merkle root and undefined leaf
versions. For leaf version 0xc2 it implements the signature message, the signature operation
budget, the key type rules, the large-element rule and a subset of opcodes. secp256k1 and
secp521r1 signatures and their hybrid are verified. A check that would need a SHRINCS
verification raises Unsupported once every other rule has passed, and so does any opcode outside
the subset, so a "valid" verdict is never a guess.

The drafts do not define error names. The ones here are descriptive and not normative.
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from . import bip340, schnorr521
from .p2mr import (
    ANNEX_TAG,
    MAX_PATH_NODES,
    MAX_STACK_SIZE,
    OP_0,
    OP_1,
    OP_16,
    OP_1NEGATE,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_NUMEQUAL,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_PUSHDATA4,
    OP_RETURN,
    OP_SUCCESS,
    Unsupported,
    ValidationError,
    _cast_to_bool,
    _encode_num,
    _parse_script,
    _script_num,
    is_p2mr,
    tagged_hash,
    tapbranch_hash,
    tapleaf_hash,
)
from .tx import Prevout, Tx, compact_size, ser_bytes, sha256

WAYSCRIPT_LEAF_VERSION = 0xC2
MAX_PUSH_SIZE = 520
MAX_INITIAL_ELEMENT_SIZE = 6000
OP_VERIFY, OP_DROP, OP_DUP, OP_SWAP, OP_SIZE = 0x69, 0x75, 0x76, 0x7C, 0x82
OP_CHECKSIGVERIFY = 0xAD

SECP256K1, SECP521R1, SHRINCS = 0x01, 0x02, 0x40
KEY_SIZE = {SECP256K1: 32, SECP521R1: 66, SHRINCS: 48}
SIG_SIZE = {SECP256K1: 64, SECP521R1: 131}  # SHRINCS takes what remains
COST = {SECP256K1: 50, SECP521R1: 131}  # SHRINCS costs the size of its signature
HASH_TYPES = {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}


def key_components(key_type: int) -> List[int]:
    """Components of a defined key type in component order; empty for an unknown key type."""
    if key_type == 0 or key_type & ~(SECP256K1 | SECP521R1 | SHRINCS):
        return []
    return [c for c in (SECP256K1, SECP521R1, SHRINCS) if key_type & c]


def input_annex(script_pubkey: bytes, witness: Sequence[bytes]) -> Optional[bytes]:
    if is_p2mr(script_pubkey) and len(witness) >= 2 and witness[-1][:1] == bytes([ANNEX_TAG]):
        return witness[-1]
    return None


def signature_message(
    tx: Tx,
    index: int,
    prevouts: Sequence[Prevout],
    hash_type: int,
    leaf_hash: bytes,
    merkle_path: bytes,
    pubkey: bytes,
) -> bytes:
    """Return 0x01 || msg, whose TapSighash is the signed message m."""
    annexes = [input_annex(spk, i.witness) for i, (_, spk) in zip(tx.vin, prevouts)]
    annex = annexes[index]
    acp = bool(hash_type & 0x80)
    m = b"\x01" + bytes([hash_type])
    m += tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(i.prevout for i in tx.vin))
        m += sha256(b"".join(a.to_bytes(8, "little") for a, _ in prevouts))
        m += sha256(b"".join(ser_bytes(s) for _, s in prevouts))
        m += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
        m += sha256(b"".join(ser_bytes(a or b"") for a in annexes))
    if hash_type & 3 not in (2, 3):
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    m += bytes([2 + (annex is not None)])
    if acp:
        amount, spk = prevouts[index]
        m += tx.vin[index].prevout + amount.to_bytes(8, "little") + ser_bytes(spk)
        m += tx.vin[index].sequence.to_bytes(4, "little")
        if annex is not None:
            m += sha256(ser_bytes(annex))
    else:
        m += index.to_bytes(4, "little")
    if hash_type & 3 == 3:
        m += sha256(tx.vout[index].serialize())
    m += tagged_hash("TapLeafPath", leaf_hash + merkle_path)
    return m + pubkey + b"\xff\xff\xff\xff"  # OP_CODESEPARATOR is outside the subset


class _Context:
    """What a signature opcode needs to know about the input being validated."""

    def __init__(self, tx, index, prevouts, leaf_hash, merkle_path, budget):
        self.tx, self.index, self.prevouts = tx, index, prevouts
        self.leaf_hash, self.merkle_path, self.budget = leaf_hash, merkle_path, budget

    def check(self, pubkey: bytes, sig: bytes) -> None:
        """Signature opcode steps 2 to 4 for a non-empty signature."""
        components = key_components(pubkey[0])
        fixed = sum(SIG_SIZE.get(c, 0) for c in components)
        cost = sum(COST.get(c, 0) for c in components)
        if SHRINCS in components:
            cost += len(sig) - 1 - fixed
        self.budget -= cost
        if self.budget < 0:
            raise ValidationError("signature operation budget exceeded")
        if not components:
            return  # unknown key type
        key_data = pubkey[1:]
        if len(key_data) != sum(KEY_SIZE[c] for c in components):
            raise ValidationError("invalid key data size")
        hash_type, body = sig[-1], sig[:-1]
        if hash_type not in HASH_TYPES:
            raise ValidationError("invalid hash type")
        if hash_type & 3 == 3 and self.index >= len(self.tx.vout):
            raise ValidationError("SIGHASH_SINGLE without matching output")
        if len(body) < fixed or (len(body) > fixed and SHRINCS not in components):
            raise ValidationError("invalid signature size")
        msg = signature_message(
            self.tx, self.index, self.prevouts, hash_type, self.leaf_hash, self.merkle_path, pubkey
        )
        m = tagged_hash("TapSighash", msg)
        for c in components:
            if c == SHRINCS:
                raise Unsupported("SHRINCS verification is not modelled")
            pk, key_data = key_data[: KEY_SIZE[c]], key_data[KEY_SIZE[c] :]
            sig_c, body = body[: SIG_SIZE[c]], body[SIG_SIZE[c] :]
            ok = bip340.verify(m, pk, sig_c) if c == SECP256K1 else schnorr521.verify(pk, m, sig_c)
            if not ok:
                raise ValidationError("invalid signature")
            m = tagged_hash("TapCombine", m + sig_c)


def _has_op_success(script: bytes) -> bool:
    i = 0
    while i < len(script):
        op = script[i]
        if op in OP_SUCCESS:
            return True
        i += 1
        if 0x01 <= op <= 0x4B:
            i += op
        elif op == OP_PUSHDATA1 and i < len(script):
            i += 1 + script[i]
        elif op == OP_PUSHDATA2:
            i += 2 + int.from_bytes(script[i : i + 2], "little")
        elif op == OP_PUSHDATA4:
            i += 4 + int.from_bytes(script[i : i + 4], "little")
    return False


def execute_wayscript(script: bytes, stack: List[bytes], ctx: _Context) -> None:
    if _has_op_success(script):
        return
    stack = list(stack)
    if len(stack) > MAX_STACK_SIZE:
        raise ValidationError("stack size limit exceeded")
    if any(len(e) > MAX_INITIAL_ELEMENT_SIZE for e in stack):
        raise ValidationError("element size limit exceeded")

    def need(n: int) -> None:
        if len(stack) < n:
            raise ValidationError("not enough stack elements")

    def small(e: bytes) -> bytes:
        if len(e) > MAX_PUSH_SIZE:
            raise ValidationError("large element read or copied")
        return e

    for op, data in _parse_script(script):
        if data is not None:
            if len(data) > MAX_PUSH_SIZE:
                raise ValidationError("element size limit exceeded")
            stack.append(data)
        elif op == OP_0:
            stack.append(b"")
        elif op == OP_1NEGATE:
            stack.append(b"\x81")
        elif OP_1 <= op <= OP_16:
            stack.append(bytes([op - OP_1 + 1]))
        elif op == OP_RETURN:
            raise ValidationError("OP_RETURN executed")
        elif op == OP_VERIFY:
            need(1)
            if not _cast_to_bool(small(stack.pop())):
                raise ValidationError("verify failed")
        elif op == OP_DROP:
            need(1)
            stack.pop()
        elif op == OP_DUP:
            need(1)
            stack.append(small(stack[-1]))
        elif op == OP_SWAP:
            need(2)
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op == OP_SIZE:
            need(1)
            stack.append(_encode_num(len(stack[-1])))
        elif op == OP_NUMEQUAL:
            need(2)
            y, x = _script_num(small(stack.pop())), _script_num(small(stack.pop()))
            stack.append(_encode_num(int(x == y)))
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD):
            need(3 if op == OP_CHECKSIGADD else 2)
            pubkey = stack.pop()
            count = _script_num(stack.pop()) if op == OP_CHECKSIGADD else 0
            sig = stack.pop()
            if not pubkey:
                raise ValidationError("empty public key")
            if sig:
                ctx.check(pubkey, sig)
            if op == OP_CHECKSIGVERIFY:
                if not sig:
                    raise ValidationError("empty signature in OP_CHECKSIGVERIFY")
            else:
                stack.append(_encode_num(count + bool(sig)))
        else:
            raise Unsupported(f"opcode 0x{op:02x} is outside the modelled subset")
        if len(stack) > MAX_STACK_SIZE:
            raise ValidationError("stack size limit exceeded")
    if len(stack) != 1:
        raise ValidationError("stack size must be exactly one after execution")
    if not _cast_to_bool(stack[0]):
        raise ValidationError("script evaluated to false")


def validate_input(tx: Tx, index: int, prevouts: Sequence[Prevout]) -> None:
    """Validate input ``index`` of ``tx``, which spends a P2MR output. Raises on failure."""
    _, spk = prevouts[index]
    if not is_p2mr(spk):
        raise ValueError("input does not spend a P2MR output")
    witness = tx.vin[index].witness
    stack = list(witness)
    if input_annex(spk, witness) is not None:
        stack.pop()
    if len(stack) < 2:
        raise ValidationError("fewer than two witness elements")
    control, script = stack.pop(), stack.pop()
    nodes, rest = divmod(len(control) - 1, 32)
    if not control or rest or nodes > MAX_PATH_NODES:
        raise ValidationError("invalid control block size")
    leaf_version, path = control[0], control[1:]
    leaf_hash = k = tapleaf_hash(script, leaf_version)
    for j in range(nodes):
        k = tapbranch_hash(k, path[32 * j : 32 * j + 32])
    if k != spk[2:]:
        raise ValidationError("witness program mismatch")
    if leaf_version != WAYSCRIPT_LEAF_VERSION:
        return  # undefined leaf version, 0xc0 included
    budget = len(compact_size(len(witness))) + sum(len(ser_bytes(e)) for e in witness)
    execute_wayscript(script, stack, _Context(tx, index, prevouts, leaf_hash, path, budget))
