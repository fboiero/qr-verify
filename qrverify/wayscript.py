"""Wayscript, the script rules of leaf version 0xc2, written from the text of the draft.

BIP 342 with three changes: signature opcodes with key types (``check`` in ``waystone.py``), a
6,000-byte limit for the elements of the initial stack, and the large-element rule, which lets
an element of more than 520 bytes be moved or dropped but not read or copied.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List

from .p2mr import (
    MAX_STACK_SIZE,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_PUSHDATA4,
    OP_SUCCESS,
    ValidationError,
    _cast_to_bool,
    _encode_num,
    _parse_script,
)

MAX_PUSH_SIZE = 520
MAX_INITIAL_ELEMENT_SIZE = 6000
NO_CODESEPARATOR = 0xFFFFFFFF

NOPS = {0x61, 0xB0, *range(0xB3, 0xBA)}
IF, NOTIF, VERIF, VERNOTIF, ELSE, ENDIF, VERIFY, RETURN = range(0x63, 0x6B)
TOALTSTACK, FROMALTSTACK, DROP2, DUP2, DUP3, OVER2, ROT2, SWAP2, IFDUP, DEPTH = range(0x6B, 0x75)
DROP, DUP, NIP, OVER, PICK, ROLL, ROT, SWAP, TUCK = range(0x75, 0x7E)
SIZE, EQUAL, EQUALVERIFY = 0x82, 0x87, 0x88
WITHIN, CODESEPARATOR, CHECKSIG, CHECKSIGVERIFY = 0xA5, 0xAB, 0xAC, 0xAD
CHECKMULTISIG, CHECKMULTISIGVERIFY = 0xAE, 0xAF
CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, CHECKSIGADD = 0xB1, 0xB2, 0xBA

UNARY = {
    0x8B: lambda a: a + 1,
    0x8C: lambda a: a - 1,
    0x8F: lambda a: -a,
    0x90: abs,
    0x91: lambda a: a == 0,
    0x92: lambda a: a != 0,
}
BINARY = {
    0x93: lambda a, b: a + b,
    0x94: lambda a, b: a - b,
    0x9A: lambda a, b: a != 0 and b != 0,
    0x9B: lambda a, b: a != 0 or b != 0,
    0x9C: lambda a, b: a == b,
    0x9D: lambda a, b: a == b,  # OP_NUMEQUALVERIFY
    0x9E: lambda a, b: a != b,
    0x9F: lambda a, b: a < b,
    0xA0: lambda a, b: a > b,
    0xA1: lambda a, b: a <= b,
    0xA2: lambda a, b: a >= b,
    0xA3: min,
    0xA4: max,
}


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 in pure Python: many OpenSSL 3 builds no longer offer it through hashlib."""
    order = list(range(16))
    perm = [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8]
    left, right = [order], [[(9 * i + 5) % 16 for i in range(16)]]
    for _ in range(4):
        left.append([perm[i] for i in left[-1]])
        right.append([perm[i] for i in right[-1]])
    shifts = [
        [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8],
        [12, 13, 11, 15, 6, 9, 9, 7, 12, 15, 11, 13, 7, 8, 7, 7],
        [13, 15, 14, 11, 7, 7, 6, 8, 13, 14, 13, 12, 5, 5, 6, 9],
        [14, 11, 12, 14, 8, 6, 5, 5, 15, 12, 15, 14, 9, 9, 8, 6],
        [15, 12, 13, 13, 9, 5, 8, 6, 14, 11, 12, 11, 8, 6, 5, 5],
    ]
    f = [
        lambda x, y, z: x ^ y ^ z,
        lambda x, y, z: (x & y) | (~x & z),
        lambda x, y, z: (x | ~y) ^ z,
        lambda x, y, z: (x & z) | (y & ~z),
        lambda x, y, z: x ^ (y | ~z),
    ]
    k1 = [0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0]
    mask = 0xFFFFFFFF
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    data += b"\x80" + bytes((55 - len(data)) % 64) + struct.pack("<Q", 8 * len(data))
    for at in range(0, len(data), 64):
        x = struct.unpack("<16I", data[at : at + 64])
        lines = []
        for words, funcs, consts in ((left, f, k1), (right, f[::-1], k2)):
            a, b, c, d, e = h
            for r in range(5):
                for i in words[r]:
                    s = shifts[r][i]
                    t = (a + funcs[r](b, c, d) + x[i] + consts[r]) & mask
                    t = ((t << s | t >> (32 - s)) + e) & mask
                    a, e, d, c, b = e, d, (c << 10 | c >> 22) & mask, b, t
            lines.append((a, b, c, d, e))
        (a, b, c, d, e), (aa, bb, cc, dd, ee) = lines
        h = [(h[1] + c + dd) & mask, (h[2] + d + ee) & mask, (h[3] + e + aa) & mask,
             (h[4] + a + bb) & mask, (h[0] + b + cc) & mask]
    return struct.pack("<5I", *h)


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


HASHES = {
    0xA6: ripemd160,
    0xA7: lambda b: hashlib.sha1(b).digest(),
    0xA8: _sha256,
    0xA9: lambda b: ripemd160(_sha256(b)),
    0xAA: lambda b: _sha256(_sha256(b)),
}


def has_op_success(script: bytes) -> bool:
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


def small(e: bytes) -> bytes:
    """An element that an opcode reads or copies."""
    if len(e) > MAX_PUSH_SIZE:
        raise ValidationError("large element read or copied")
    return e


def number(e: bytes, max_size: int = 4) -> int:
    # Minimal encoding (MINIMALDATA) is policy, so it is not checked.
    if len(small(e)) > max_size:
        raise ValidationError("invalid script number")
    n = int.from_bytes(e, "little")
    return n if not e or not e[-1] & 0x80 else -(n & ~(0x80 << (8 * (len(e) - 1))))


def _check_locktime(want: int, tx, index: int) -> None:
    """BIP 65."""
    if want < 0:
        raise ValidationError("negative locktime")
    if (want < 500_000_000) != (tx.locktime < 500_000_000) or want > tx.locktime:
        raise ValidationError("unsatisfied locktime")
    if tx.vin[index].sequence == 0xFFFFFFFF:
        raise ValidationError("unsatisfied locktime")


def _check_sequence(want: int, tx, index: int) -> None:
    """BIP 112."""
    if want < 0:
        raise ValidationError("negative locktime")
    if want & 1 << 31:
        return
    have = tx.vin[index].sequence
    if tx.version & 0xFFFFFFFF < 2 or have & 1 << 31:
        raise ValidationError("unsatisfied locktime")
    if (want ^ have) & 1 << 22 or want & 0xFFFF > have & 0xFFFF:
        raise ValidationError("unsatisfied locktime")


def execute(script: bytes, stack: List[bytes], ctx) -> None:
    """Run ``script``. ``ctx`` has the transaction and checks signatures. Raises on failure."""
    if has_op_success(script):
        return
    stack = run(script, stack, ctx)
    if len(stack) != 1:
        raise ValidationError("stack size must be exactly one after execution")
    if not _cast_to_bool(stack[0]):
        raise ValidationError("script evaluated to false")


def run(script: bytes, stack: List[bytes], ctx) -> List[bytes]:
    """Run the opcodes and return the final stack."""
    stack = list(stack)
    if len(stack) > MAX_STACK_SIZE:
        raise ValidationError("stack size limit exceeded")
    if any(len(e) > MAX_INITIAL_ELEMENT_SIZE for e in stack):
        raise ValidationError("element size limit exceeded")
    alt: List[bytes] = []
    branches: List[bool] = []
    codesep = NO_CODESEPARATOR

    def need(n: int) -> None:
        if len(stack) < n:
            raise ValidationError("not enough stack elements")

    def verify(ok: bool) -> None:
        if not ok:
            raise ValidationError("verify failed")

    for position, (op, data) in enumerate(_parse_script(script)):
        if data is not None and len(data) > MAX_PUSH_SIZE:
            raise ValidationError("element size limit exceeded")
        live = all(branches)
        if not live and not IF <= op <= ENDIF:  # OP_VERIF and OP_VERNOTIF fail in any branch
            continue

        # Constants and control flow.
        if data is not None:
            stack.append(data)
        elif op == 0x00:
            stack.append(b"")
        elif op == 0x4F:
            stack.append(b"\x81")
        elif 0x51 <= op <= 0x60:
            stack.append(bytes([op - 0x50]))
        elif op in NOPS:
            pass
        elif op in (IF, NOTIF):
            taken = False
            if live:
                need(1)
                condition = small(stack.pop())
                if condition not in (b"", b"\x01"):
                    raise ValidationError("OP_IF argument must be empty or 0x01")
                taken = (condition == b"\x01") == (op == IF)
            branches.append(taken)
        elif op == ELSE:
            if not branches:
                raise ValidationError("unbalanced conditional")
            branches[-1] = not branches[-1]
        elif op == ENDIF:
            if not branches:
                raise ValidationError("unbalanced conditional")
            branches.pop()
        elif op == VERIFY:
            need(1)
            verify(_cast_to_bool(small(stack.pop())))
        elif op == RETURN:
            raise ValidationError("OP_RETURN executed")

        # Moves: a large element may be anywhere among the operands.
        elif op == TOALTSTACK:
            need(1)
            alt.append(stack.pop())
        elif op == FROMALTSTACK:
            if not alt:
                raise ValidationError("not enough stack elements")
            stack.append(alt.pop())
        elif op == DROP:
            need(1)
            stack.pop()
        elif op == DROP2:
            need(2)
            del stack[-2:]
        elif op == NIP:
            need(2)
            del stack[-2]
        elif op == SWAP:
            need(2)
            stack[-2:] = [stack[-1], stack[-2]]
        elif op == ROT:
            need(3)
            stack.append(stack.pop(-3))
        elif op == SWAP2:
            need(4)
            stack[-4:] = stack[-2:] + stack[-4:-2]
        elif op == ROT2:
            need(6)
            stack[-6:] = stack[-4:] + stack[-6:-4]
        elif op == ROLL:
            need(2)
            n = number(stack.pop())
            if not 0 <= n < len(stack):
                raise ValidationError("not enough stack elements")
            stack.append(stack.pop(-n - 1))
        elif op == DEPTH:
            stack.append(_encode_num(len(stack)))
        elif op == SIZE:
            need(1)
            stack.append(_encode_num(len(stack[-1])))

        # Copies: only the element that is copied has to be small.
        elif op == DUP:
            need(1)
            stack.append(small(stack[-1]))
        elif op == DUP2:
            need(2)
            stack += [small(e) for e in stack[-2:]]
        elif op == DUP3:
            need(3)
            stack += [small(e) for e in stack[-3:]]
        elif op == OVER:
            need(2)
            stack.append(small(stack[-2]))
        elif op == OVER2:
            need(4)
            stack += [small(e) for e in stack[-4:-2]]
        elif op == TUCK:
            need(2)
            stack.insert(-2, small(stack[-1]))
        elif op == PICK:
            need(2)
            n = number(stack.pop())
            if not 0 <= n < len(stack):
                raise ValidationError("not enough stack elements")
            stack.append(small(stack[-n - 1]))
        elif op == IFDUP:
            need(1)
            if _cast_to_bool(small(stack[-1])):
                stack.append(stack[-1])

        # Everything else reads its operands.
        elif op in (EQUAL, EQUALVERIFY):
            need(2)
            same = small(stack.pop()) == small(stack.pop())
            if op == EQUAL:
                stack.append(b"\x01" if same else b"")
            else:
                verify(same)
        elif op in UNARY:
            need(1)
            stack.append(_encode_num(int(UNARY[op](number(stack.pop())))))
        elif op in BINARY:
            need(2)
            b, a = number(stack.pop()), number(stack.pop())
            result = int(BINARY[op](a, b))
            if op == 0x9D:
                verify(bool(result))
            else:
                stack.append(_encode_num(result))
        elif op == WITHIN:
            need(3)
            high, low, x = number(stack.pop()), number(stack.pop()), number(stack.pop())
            stack.append(_encode_num(int(low <= x < high)))
        elif op in HASHES:
            need(1)
            stack.append(HASHES[op](small(stack.pop())))
        elif op == CHECKLOCKTIMEVERIFY:
            need(1)
            _check_locktime(number(stack[-1], 5), ctx.tx, ctx.index)
        elif op == CHECKSEQUENCEVERIFY:
            need(1)
            _check_sequence(number(stack[-1], 5), ctx.tx, ctx.index)

        # Signatures.
        elif op == CODESEPARATOR:
            codesep = position
        elif op in (CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD):
            need(3 if op == CHECKSIGADD else 2)
            pubkey = stack.pop()
            count = number(stack.pop()) if op == CHECKSIGADD else 0
            sig = stack.pop()
            if not pubkey:
                raise ValidationError("empty public key")
            if sig:
                ctx.check(pubkey, sig, codesep)
            if op == CHECKSIGVERIFY:
                if not sig:
                    raise ValidationError("empty signature in OP_CHECKSIGVERIFY")
            else:
                stack.append(_encode_num(count + bool(sig)))
        elif op in (CHECKMULTISIG, CHECKMULTISIGVERIFY):
            raise ValidationError("OP_CHECKMULTISIG is disabled")
        else:
            raise ValidationError("invalid opcode")
        if len(stack) + len(alt) > MAX_STACK_SIZE:
            raise ValidationError("stack size limit exceeded")

    if branches:
        raise ValidationError("unbalanced conditional")
    return stack
