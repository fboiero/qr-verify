#!/usr/bin/env python3
"""Generate and check spend vectors for the Waystone and Wayscript drafts.

The generator does not use the validator (qrverify.waystone) to build anything. Trees and
control blocks come from the Python code in the Waystone draft, and signature messages from a
second implementation below (RIPEMD-160 is shared, and tested against published hashes). The validator then has to reach the stated verdict.

Usage:
    python -m qrverify.waystone_vectors --write vectors/waystone_p2mr_spending.json
    python -m qrverify.waystone_vectors vectors/waystone_p2mr_spending.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from . import bip340, schnorr521, waystone
from .shrincs_signer import BALANCED, named_key
from .tx import Tx
from .wayscript import ripemd160
from .wayscript_cases import asm, cases

DRAFTS = {
    "waystone": "https://github.com/BitcoinWaystone/bips/pull/2 at e656aaba",
    "wayscript": "https://github.com/BitcoinWaystone/bips/pull/1 at 4e627caf",
    "secp521r1": "https://github.com/BitcoinWaystone/bips/pull/3 at 32ad5511",
    "shrincs": "https://github.com/SHRINCS/shrincs-bip at 996038b9 (BIP 363, bitcoin/bips #2407)",
}

# ---------------------------------------------------------------------------------------------
# From the Waystone draft (CC0-1.0 OR MIT), unchanged except for ser_script
# ---------------------------------------------------------------------------------------------


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def ser_script(s: bytes) -> bytes:
    n = len(s)
    return (bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)) + s


def taproot_tree_helper(script_tree):
    if isinstance(script_tree, tuple):
        leaf_version, script = script_tree
        h = tagged_hash("TapLeaf", bytes([leaf_version]) + ser_script(script))
        return ([((leaf_version, script), bytes())], h)
    left, left_h = taproot_tree_helper(script_tree[0])
    right, right_h = taproot_tree_helper(script_tree[1])
    ret = [(l, c + right_h) for l, c in left] + [(l, c + left_h) for l, c in right]
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return (ret, tagged_hash("TapBranch", left_h + right_h))


def p2mr_output_script(script_tree):
    info, h = taproot_tree_helper(script_tree)
    if any(len(path) > 32 * 128 for _, path in info):
        raise ValueError("Merkle path exceeds 128 levels")
    return bytes([0x52, 0x20]) + h


# ---------------------------------------------------------------------------------------------
# Test keys, signing and a second signature message implementation
# ---------------------------------------------------------------------------------------------


def _pub(d: int):
    x, y = bip340._to_affine(bip340._jmul(bip340.G, d))
    return (d if y % 2 == 0 else bip340.N - d), x.to_bytes(32, "big")


def key(name: str):
    """A public test key: its secret is the hash of a fixed string. Never use it for funds."""
    d = int.from_bytes(hashlib.sha256(b"qr-verify waystone test key " + name.encode()).digest(), "big")
    return _pub(d % bip340.N)


def sign(d: int, msg: bytes) -> bytes:
    """BIP-340 signing with 32 zero bytes of auxiliary randomness."""
    d, px = _pub(d)
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", bytes(32)), "big")).to_bytes(32, "big")
    k = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % bip340.N
    k, rx = _pub(k)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % bip340.N
    return rx + ((k + e * d) % bip340.N).to_bytes(32, "big")


def _affine521(d: int):
    x, y, z = schnorr521.multiply(schnorr521.G, d)
    i = pow(z, -1, schnorr521.P)
    return x * i * i % schnorr521.P, y * i * i * i % schnorr521.P


def pub521(d: int) -> bytes:
    x, y = _affine521(d)
    return bytes([8 + 2 * (y & 1) + (x >> 520)]) + x.to_bytes(66, "big")[1:]


def key521(name: str):
    """A public secp521r1 test key, derived like the ones above. Never use it for funds."""
    d = int.from_bytes(hashlib.sha512(b"qr-verify waystone test key " + name.encode()).digest(), "big")
    return d, pub521(d)


def _xsha256(tag: str, x: bytes, size: int) -> bytes:
    z = len(x).to_bytes(4, "big") + x
    return b"".join(tagged_hash(tag, z + i.to_bytes(4, "big")) for i in range(size // 32 + 1))[:size]


def sign521(d: int, msg: bytes, aux: bytes = bytes(32)) -> bytes:
    """Default signing of the secp521r1 draft, with 32 zero bytes of auxiliary randomness."""
    pk = pub521(d)
    mask = _xsha256("secp521r1-schnorr/aux", aux + pk, 66)
    t = bytes(a ^ b for a, b in zip(d.to_bytes(66, "big"), mask))
    k = int.from_bytes(_xsha256("secp521r1-schnorr/nonce", t + pk + msg, 66), "big") % 2**521
    assert 0 < k < schnorr521.N
    r = pub521(k)
    e = int.from_bytes(tagged_hash("secp521r1-schnorr/challenge", r + pk + msg), "big")
    s = (k + e * d) % schnorr521.N
    return bytes([r[0] + 16 + 4 * (s >> 520)]) + r[1:] + s.to_bytes(66, "big")[1:]


def sign_hybrid(d1: int, d2: int, m: bytes) -> bytes:
    """Component signatures for key type 0x03: the second one commits to the first."""
    first = sign(d1, m)
    return first + sign521(d2, tagged_hash("TapCombine", m + first))


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def _sha(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


class Spend:
    """A transaction under construction. Inputs are dicts; witnesses may be set at any time."""

    def __init__(self, n_outputs: int = 1):
        self.ins: list = []
        self.outs = [(90_000 - i, b"\x00\x14" + bytes([0x30 + i]) * 20) for i in range(n_outputs)]
        self.version, self.locktime = 2, 0

    def add(self, spk: bytes, witness=(), amount: int = 100_000) -> int:
        i = len(self.ins)
        self.ins.append(
            {
                "outpoint": hashlib.sha256(b"prevout %d" % i).digest() + struct.pack("<I", i),
                "sequence": 0xFFFFFFFD,
                "amount": amount,
                "spk": spk,
                "witness": list(witness),
            }
        )
        return i

    def serialize(self) -> bytes:
        # BIP 144: the witness format is used only if some input has a witness.
        segwit = any(i["witness"] for i in self.ins)
        out = struct.pack("<I", self.version) + (b"\x00\x01" if segwit else b"") + bytes([len(self.ins)])
        for i in self.ins:
            out += i["outpoint"] + b"\x00" + struct.pack("<I", i["sequence"])
        out += bytes([len(self.outs)])
        for amount, spk in self.outs:
            out += struct.pack("<Q", amount) + ser_script(spk)
        for i in self.ins if segwit else ():
            out += ser_script(b"\x00" * len(i["witness"]))[: 1 if len(i["witness"]) < 253 else 3]
            out += b"".join(ser_script(e) for e in i["witness"])
        return out + struct.pack("<I", self.locktime)

    def annex(self, i: int) -> bytes:
        p = self.ins[i]
        p2mr = len(p["spk"]) == 34 and p["spk"][:2] == b"\x52\x20"
        w = p["witness"]
        return w[-1] if p2mr and len(w) > 1 and w[-1].startswith(b"\x50") else b""

    def message(self, n: int, ht: int, leaf, path: bytes, pubkey: bytes, codesep: int = 0xFFFFFFFF) -> bytes:
        """Fields of the Wayscript signature message in order, hash not applied."""
        me, everyone, anyone = self.ins[n], self.ins, ht >= 0x80
        fields = [b"\x01", bytes([ht]), struct.pack("<II", self.version, self.locktime)]
        if not anyone:
            fields += [
                _sha(*(p["outpoint"] for p in everyone)),
                _sha(*(struct.pack("<Q", p["amount"]) for p in everyone)),
                _sha(*(ser_script(p["spk"]) for p in everyone)),
                _sha(*(struct.pack("<I", p["sequence"]) for p in everyone)),
                _sha(*(ser_script(self.annex(i)) for i in range(len(everyone)))),
            ]
        if ht in (0x01, 0x81):
            fields.append(_sha(*(struct.pack("<Q", a) + ser_script(s) for a, s in self.outs)))
        fields.append(b"\x03" if self.annex(n) else b"\x02")
        if anyone:
            fields += [me["outpoint"], struct.pack("<Q", me["amount"]), ser_script(me["spk"])]
            fields.append(struct.pack("<I", me["sequence"]))
            if self.annex(n):
                fields.append(_sha(ser_script(self.annex(n))))
        else:
            fields.append(struct.pack("<I", n))
        if ht in (0x03, 0x83):
            amount, spk = self.outs[n]
            fields.append(_sha(struct.pack("<Q", amount), ser_script(spk)))
        leaf_hash = tagged_hash("TapLeaf", bytes([leaf[0]]) + ser_script(leaf[1]))
        fields += [tagged_hash("TapLeafPath", leaf_hash + path), pubkey, struct.pack("<I", codesep)]
        return b"".join(fields)

    def bip342_message(self, n: int, ht: int, leaf) -> bytes:
        """The Tapscript message (epoch 0, key_version 0) for an input without an annex."""
        ins = self.ins
        leaf_hash = tagged_hash("TapLeaf", bytes([leaf[0]]) + ser_script(leaf[1]))
        return b"".join(
            [
                bytes([0, ht]),
                struct.pack("<II", self.version, self.locktime),
                _sha(*(p["outpoint"] for p in ins)),
                _sha(*(struct.pack("<Q", p["amount"]) for p in ins)),
                _sha(*(ser_script(p["spk"]) for p in ins)),
                _sha(*(struct.pack("<I", p["sequence"]) for p in ins)),
                _sha(*(struct.pack("<Q", a) + ser_script(s) for a, s in self.outs)),
                b"\x02",
                struct.pack("<I", n),
                leaf_hash,
                b"\x00",
                b"\xff" * 4,
            ]
        )


def push(b: bytes) -> bytes:
    assert 0 < len(b) <= 520
    if len(b) <= 75:
        return bytes([len(b)]) + b
    return (b"\x4c" + bytes([len(b)]) if len(b) < 256 else b"\x4d" + struct.pack("<H", len(b))) + b


# ---------------------------------------------------------------------------------------------
# Vectors
# ---------------------------------------------------------------------------------------------

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "vectors" / "waystone_p2mr_spending.json"
W = 0xC2
TRUE = b"\x01"
A_PUSH = b"\x01" * 80


def build() -> list:
    vectors: list = []

    def emit(name, spend, index, error, comment, msg=None):
        v = {
            "id": name,
            "tx": spend.serialize().hex(),
            "prevouts": [{"amountSats": p["amount"], "scriptPubKey": p["spk"].hex()} for p in spend.ins],
            "txinIndex": index,
            "valid": error is None,
            "comment": comment,
        }
        if error is not None:
            v["error"] = error
        if msg is not None:
            v["intermediary"] = {"sigMsg": msg.hex(), "sigHash": tagged_hash("TapSighash", msg).hex()}
        vectors.append(v)

    def path_of(tree, i):
        return taproot_tree_helper(tree)[0][i][1]

    def simple(name, leaf, stack, error, comment, annex=None, control=None, spk=None):
        s = Spend()
        w = list(stack) + [leaf[1], bytes([leaf[0]]) if control is None else control]
        s.add(p2mr_output_script(leaf) if spk is None else spk, w + ([annex] if annex else []))
        emit(name, s, 0, error, comment)

    d, px = key("a")
    pk = b"\x01" + px
    checksig = push(pk) + b"\xac"
    op_true = b"\x51"

    # --- P2MR layer -------------------------------------------------------------------------
    simple("p2mr_single_leaf", (W, op_true), [], None, "a Wayscript leaf OP_1 at depth zero")
    tree = [(W, op_true), [(W, b"\x52"), (W, b"\x53")]]
    s = Spend()
    s.add(p2mr_output_script(tree), [b"\x53", bytes([W]) + path_of(tree, 2)])
    emit("p2mr_depth_two", s, 0, None, "third leaf of a three-leaf tree")
    s = Spend()
    s.add(p2mr_output_script(tree), [b"\x53", bytes([W]) + path_of(tree, 0)])
    emit("p2mr_path_of_another_leaf", s, 0, "witness program mismatch", "the Merkle path belongs to the first leaf")

    for version, script, why in (
        (0xC0, b"\x6a", "0xc0 is Tapscript in Taproot but is undefined in P2MR, so OP_RETURN does not run"),
        (0xC1, b"\x6a", "the control byte 0xc1 of a BIP 360 Tapscript spend is here the undefined version 0xc1"),
        (0xC3, b"\x6a", "there is no parity bit: 0xc3 is its own undefined version and not Wayscript"),
        (0x51, b"\x6a", "an odd undefined leaf version"),
    ):
        simple(f"p2mr_undefined_leaf_version_{version:02x}", (version, script), [], None, why)
    simple("p2mr_wayscript_runs", (W, b"\x6a"), [], "OP_RETURN executed", "the same script under 0xc2 runs and fails")
    simple(
        "p2mr_control_byte_c3_for_c2_leaf", (W, op_true), [], "witness program mismatch",
        "masking the lowest bit of the control byte, as BIP 341 does, would accept this", control=b"\xc3",
    )

    for depth in (128, 129):
        leaf = (W, op_true)
        nodes = [hashlib.sha256(b"node %d" % i).digest() for i in range(depth)]
        k = tagged_hash("TapLeaf", bytes([W]) + ser_script(op_true))
        for n in nodes:
            k = tagged_hash("TapBranch", min(k, n) + max(k, n))
        simple(
            f"p2mr_depth_{depth}", leaf, [], None if depth == 128 else "invalid control block size",
            f"a Merkle path of {depth} nodes", control=bytes([W]) + b"".join(nodes), spk=b"\x52\x20" + k,
        )
    simple("p2mr_control_block_trailing_byte", (W, op_true), [], "invalid control block size",
           "a correct control block with one extra byte: only its size is wrong", control=bytes([W, 0]))
    simple("p2mr_control_block_empty", (W, op_true), [], "invalid control block size",
           "a control block of 0 bytes", control=b"")
    spk = p2mr_output_script((W, op_true))
    for name, w, error, why in (
        ("p2mr_empty_witness", [], "fewer than two witness elements", "no witness elements"),
        ("p2mr_one_element", [bytes([W])], "fewer than two witness elements", "only a control block"),
        ("p2mr_one_element_like_annex", [b"\x50"], "fewer than two witness elements",
         "one element that starts with 0x50 is not an annex, and one element is not enough"),
        ("p2mr_annex_and_control_block", [bytes([W]), b"\x50"], "fewer than two witness elements",
         "one element is left once the annex is removed"),
    ):
        s = Spend()
        s.add(spk, w)
        emit(name, s, 0, error, why)
    simple("p2mr_with_annex", (W, op_true), [], None, "the annex is removed before the control block is read", annex=b"\x50\x01")

    # --- Empty leaf script ------------------------------------------------------------------
    empty = (W, b"")
    for name, stack, error, why in (
        ("true_element", [TRUE], None, "an empty Wayscript leaf needs no key: any single true element spends it"),
        ("empty_stack", [], "stack size must be exactly one after execution", "nothing is left on the stack"),
        ("false_element", [b""], "script evaluated to false", "the only element is false"),
        ("negative_zero", [b"\x80"], "script evaluated to false", "negative zero is false"),
        ("two_elements", [TRUE, TRUE], "stack size must be exactly one after execution", "two true elements"),
        ("6000_byte_element", [TRUE * 6000], None,
         "BIP 342 would reject it at 520 bytes. The limit here is 6,000, and only the final check reads it"),
        ("6001_byte_element", [TRUE * 6001], "element size limit exceeded", "one byte over the limit for initial elements"),
    ):
        simple(f"empty_leaf_{name}", empty, stack, error, why)

    # --- Element and stack limits -----------------------------------------------------------
    simple("large_element_drop", (W, b"\x75\x51"), [TRUE * 521], None, "OP_DROP may remove a large element")
    simple("large_element_swap", (W, b"\x7c\x75"), [TRUE * 521, TRUE], None,
           "OP_SWAP may move a large element, and the final check may read it")
    simple("large_element_size", (W, b"\x82\x02\x09\x02\x9c\x69\x75\x51"), [TRUE * 521], None,
           "OP_SIZE may measure a large element: 521 OP_NUMEQUALVERIFY")
    simple("large_element_dup", (W, b"\x76\x75\x75\x51"), [TRUE * 521], "large element read or copied",
           "OP_DUP may not copy a large element")
    simple("element_520_dup", (W, b"\x76\x75\x75\x51"), [TRUE * 520], None, "an element of 520 bytes is not large")
    simple("large_element_verify", (W, b"\x69\x51"), [TRUE * 521], "large element read or copied",
           "OP_VERIFY may not read a large element")
    simple("push_521_bytes", (W, b"\x4d\x09\x02" + TRUE * 521 + b"\x75\x51"), [], "element size limit exceeded",
           "the limit on pushes in the script stays at 520 bytes")
    simple("stack_1000_elements_push", (W, op_true), [TRUE] * 1000, "stack size limit exceeded",
           "OP_1 makes the stack 1,001 elements")

    # --- Key types --------------------------------------------------------------------------
    for t in (0x00, 0x04, 0x05, 0x80, 0xC0):
        simple(f"unknown_key_type_{t:02x}", (W, push(bytes([t]) + px) + b"\xac"), [TRUE], None,
               "an unknown key type accepts any non-empty signature")
    simple("unknown_key_type_empty_signature", (W, push(b"\x04" + px) + b"\xac"), [b""], "script evaluated to false",
           "an empty signature is a failed check for every key type")
    for name in ("unprefixed", "unprefixed 2", "unprefixed 3", "unprefixed 4"):
        bare = key(name)[1]
        if not waystone.key_components(bare[0]):
            break
    simple("bip340_key_without_type_byte", (W, push(bare) + b"\xac"), [TRUE], None,
           f"a 32-byte BIP 340 key without the 0x01 prefix: its first byte 0x{bare[0]:02x} is read as an unknown "
           "key type, so anyone can spend")
    simple("empty_public_key", (W, b"\x00\xac"), [TRUE], "empty public key", "an empty public key always fails")
    any_sig = b"\x01" * 65
    for name, t, data, sig, error, why in (
        ("key_data_31_bytes", 1, px[:31], any_sig, "invalid key data size", "one byte short"),
        ("hybrid_41_with_secp256k1_key_only", 0x41, px, b"\x01" * 100, "invalid key data size",
         "key type 0x41 expects 80 bytes of key data"),
        ("hybrid_03_signature_of_one_component", 0x03, px + bytes(66), b"\x01" * 65 + b"\x01" * 66,
         "invalid signature size", "key type 0x03 expects 195 bytes before the hash type"),
        ("secp521r1_signature_64_bytes", 0x02, bytes(66), any_sig + b"\x01" * 66, "invalid signature size",
         "key type 0x02 expects 131 bytes before the hash type and gets 130"),
    ):
        simple(name, (W, push(bytes([t]) + data) + b"\xac"), [sig], error, why)

    # --- secp256k1 signatures ---------------------------------------------------------------
    def signed(tree, i, ht=0x01, annex=None, extra=(), n_outputs=1, position=0, secret=d, pubkey=pk):
        """Spend leaf ``i``; returns the spend, its index, the message and the signature."""
        s = Spend(n_outputs)
        for e in extra[:position]:
            s.add(*e)
        leaf, path = taproot_tree_helper(tree)[0][i]
        tail = [leaf[1], bytes([leaf[0]]) + path] + ([annex] if annex else [])
        n = s.add(p2mr_output_script(tree), [b""] + tail)
        for e in extra[position:]:
            s.add(*e)
        msg = s.message(n, ht, leaf, path, pubkey)
        sig = sign(secret, tagged_hash("TapSighash", msg)) + bytes([ht])
        s.ins[n]["witness"][0] = sig
        return s, n, msg, sig

    leaf = (W, checksig)
    two = [leaf, (W, op_true)]
    other = (b"\x00\x14" + b"\x77" * 20, [b"\x01", b"\x02"], 50_000)
    for ht in (0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        s, n, msg, _ = signed(two, 0, ht, extra=[other], n_outputs=2, position=1)
        emit(f"secp256k1_hash_type_{ht:02x}", s, n, None, "second of two inputs, leaf at depth one", msg)
    s, n, msg, sig = signed(leaf, 0)
    emit("secp256k1_depth_zero", s, n, None, "a single-leaf tree: the Merkle path in the message is empty", msg)

    def variant(name, change, error, why):
        s, n, msg, sig = signed(leaf, 0)
        change(s, n, sig)
        emit(name, s, n, error, why)

    def set_sig(value):
        def change(s, n, sig):
            s.ins[n]["witness"][0] = value(s, n, sig)
        return change

    variant("secp256k1_flipped_bit", set_sig(lambda s, n, x: bytes([x[0] ^ 1]) + x[1:]), "invalid signature", "one bit of the signature flipped")
    variant("secp256k1_empty_signature", set_sig(lambda s, n, x: b""), "script evaluated to false", "an empty signature")
    # A 64-byte signature loses its last byte as hash type. Pick one whose last byte is a valid
    # hash type, so that only the signature size rule can reject it, and one where it is not.
    found = {}
    for lock in range(4000):
        s = Spend()
        s.locktime = lock
        n = s.add(p2mr_output_script(leaf), [b"", leaf[1], bytes([W])])
        msg = s.message(n, 0x01, leaf, b"", pk)
        x = sign(d, tagged_hash("TapSighash", msg))
        kind = x[63] in (0x01, 0x02, 0x81, 0x82)
        if kind not in found:
            s.ins[n]["witness"][0] = x
            found[kind] = s
        if len(found) == 2:
            break
    emit("secp256k1_no_hash_type_byte", found[False], 0, "invalid hash type",
         "a 64-byte signature: its last byte is read as the hash type and is not a valid one")
    emit("secp256k1_no_hash_type_byte_valid_last_byte", found[True], 0, "invalid signature size",
         "a 64-byte signature whose last byte is a valid hash type, which leaves 63 bytes")
    variant("secp256k1_extra_byte", set_sig(lambda s, n, x: x[:64] + b"\x00" + x[64:]), "invalid signature size", "65 bytes before the hash type")

    def default_hash_type(s, n, sig):
        m = s.message(n, 0x00, leaf, b"", pk)
        # SIGHASH_DEFAULT commits to the outputs, which message() adds only for 0x01 and 0x81.
        cut = 1 + 1 + 8 + 32 * 5
        m = m[:cut] + _sha(*(struct.pack("<Q", a) + ser_script(o) for a, o in s.outs)) + m[cut:]
        return sign(d, tagged_hash("TapSighash", m)) + b"\x00"

    variant("secp256k1_hash_type_00", set_sig(default_hash_type), "invalid hash type", "SIGHASH_DEFAULT is not allowed, even with a matching signature")
    variant("secp256k1_bip342_message", set_sig(lambda s, n, x: sign(d, tagged_hash("TapSighash", s.bip342_message(n, 1, leaf))) + b"\x01"),
            "invalid signature", "signed over the BIP 342 message with key_version 0x00")
    variant("secp256k1_message_for_another_key", set_sig(lambda s, n, x: sign(d, tagged_hash("TapSighash", s.message(n, 1, leaf, b"", b"\x01" + key("b")[1]))) + b"\x01"),
            "invalid signature", "the message commits to the whole public key, and this one names another key")

    s = Spend(1)
    s.add(*other)
    n = s.add(p2mr_output_script(leaf), [b"\x01" * 64 + b"\x03", leaf[1], bytes([W])])
    emit("sighash_single_without_output", s, n, "SIGHASH_SINGLE without matching output", "input 1 of a transaction with one output")

    long_pk = pk + b"\x00"
    s, n, msg, sig = signed((W, push(long_pk) + b"\xac"), 0, pubkey=long_pk)
    emit("key_data_33_bytes", s, n, "invalid key data size",
         "one byte long, with a signature that is valid for the first 32 bytes and commits to all 34")

    # A leaf at two depths of the tree.
    twice = [leaf, [leaf, (W, op_true)]]
    s, n, msg, sig = signed(twice, 0)
    emit("same_leaf_depth_one", s, n, None, "the same leaf is in the tree at depths one and two", msg)
    s.ins[n]["witness"][-1] = bytes([W]) + path_of(twice, 1)
    emit("same_leaf_path_replaced", s, n, "invalid signature", "the signature for depth one with the valid path of depth two")

    # Annexes.
    s, n, msg, sig = signed(leaf, 0, annex=b"\x50")
    emit("annex_single_byte", s, n, None, "the shortest annex, the byte 0x50, is part of the message", msg)
    s.ins[n]["witness"].pop()
    emit("annex_single_byte_removed", s, n, "invalid signature", "the annex 0x50 differs from no annex")
    peer_spk = p2mr_output_script((0xC5, op_true))
    peer = (peer_spk, [op_true, b"\xc5", b"\x50\xaa"], 60_000)
    bare_peer = (peer_spk, [op_true, b"\xc5"], 60_000)
    for ht, tag in ((0x01, "all"), (0x81, "anyonecanpay")):
        for name, before, after in (
            ("added", bare_peer, [op_true, b"\xc5", b"\x50\xaa"]),
            ("removed", peer, [op_true, b"\xc5"]),
            ("changed", peer, [op_true, b"\xc5", b"\x50\xab"]),
        ):
            s, n, msg, sig = signed(leaf, 0, ht, extra=[before])
            s.ins[1]["witness"] = list(after)
            ok = ht == 0x81
            emit(f"peer_annex_{name}_{tag}", s, n, None if ok else "invalid signature",
                 "the annex of another P2MR input, of undefined leaf version 0xc5, changes after signing",
                 msg if ok else None)
    for name, spk in (
        ("p2tr", b"\x51\x20" + key("c")[1]),
        ("p2a", bytes.fromhex("51024e73")),
        ("unknown_witness_version", b"\x53\x20" + b"\x33" * 32),
        ("p2mr_version_other_length", b"\x52\x21" + b"\x33" * 33),
    ):
        s, n, msg, sig = signed(leaf, 0, extra=[(spk, [b"\x01", b"\x50\xaa"], 70_000)])
        s.ins[1]["witness"] = [b"\x01", b"\x50\xbb"]
        emit(f"peer_{name}_element_like_annex", s, n, None,
             "the last witness element of an input that is not P2MR starts with 0x50 and changes after signing", msg)

    # Signature operation budget: one signature checked k times.
    def repeated(k):
        return b"\x76" * (k - 1) + (push(pk) + b"\xad") * (k - 1) + push(pk) + b"\xac"

    def budget_left(k, annex=None):
        s, n, msg, sig = signed((W, repeated(k)), 0, annex=annex)
        w = s.ins[n]["witness"]
        return 1 + sum(len(ser_script(e)) for e in w) - 50 * k, s, n, msg

    k = 1
    while budget_left(k + 1)[0] >= 0:
        k += 1
    left, s, n, msg = budget_left(k)
    emit("budget_enough", s, n, None, f"{k} checks of one signature leave {left} units", msg)
    left, s, n, msg = budget_left(k + 1)
    assert -50 <= left < 0
    emit("budget_exceeded_without_extra_50", s, n, "signature operation budget exceeded",
         f"{k + 1} checks are {-left} units short: the 50 units that BIP 342 adds would pay for them")
    while left > -2:  # an annex adds at least two units: its length and one byte
        k += 1
        left = budget_left(k + 1)[0]
    exact, s, n, msg = budget_left(k + 1, b"\x50" + bytes(-left - 2))
    assert exact == 0, exact
    emit("budget_exact_with_annex", s, n, None, "an annex adds the missing units and leaves 0", msg)

    # --- secp521r1 signatures and the 0x03 hybrid ---------------------------------------------
    q, qx = key521("a")
    q2, qx2 = key521("b")

    def custom(pubkey, make, name, error, why, ht=0x01, **kw):
        """One OP_CHECKSIG of ``pubkey``; ``make`` returns the signature body for the sighash."""
        lf = (W, push(pubkey) + b"\xac")
        s = Spend(**kw)
        n = s.add(p2mr_output_script(lf), [b"", lf[1], bytes([W])])
        msg = s.message(n, ht, lf, b"", pubkey)
        s.ins[n]["witness"][0] = make(tagged_hash("TapSighash", msg)) + bytes([ht])
        emit(name, s, n, error, why, None if error else msg)

    bad = "invalid signature"
    k521, k03 = b"\x02" + qx, b"\x03" + px + qx
    for ht in (0x01, 0x83):
        custom(k521, lambda m: sign521(q, m), f"secp521r1_hash_type_{ht:02x}", None, "standalone secp521r1", ht)
        custom(k03, lambda m: sign_hybrid(d, q, m), f"hybrid_03_hash_type_{ht:02x}", None,
               "secp256k1 and secp521r1 in component order", ht)
    custom(k521, lambda m: sign521(q2, m), "secp521r1_signature_of_another_key", bad, "signed with another key")
    custom(k521, lambda m: (lambda x: bytes([x[0] ^ 2]) + x[1:])(sign521(q, m)), "secp521r1_negated_nonce_point", bad,
           "the parity bit of R in the signature header is flipped")
    custom(k521, lambda m: (lambda x: bytes([x[0] ^ 32]) + x[1:])(sign521(q, m)), "secp521r1_reserved_header_bit", bad,
           "bit 5 of the signature header must be 0")
    custom(b"\x02" + bytes([qx[0] ^ 32]) + qx[1:], lambda m: sign521(q, m), "secp521r1_public_key_header", bad,
           "bit 5 of the public key header must be 0")

    def second_on(message):
        return lambda m: (lambda x: x + sign521(q, message(m, x)))(sign(d, m))

    custom(k03, second_on(lambda m, x: m), "hybrid_03_second_signs_the_sighash", bad,
           "both signatures are over the sighash: the second one must be over TapCombine(sighash || first)")
    custom(k03, lambda m: (lambda x: bytes([x[0] ^ 1]) + x[1:] + sign521(q, tagged_hash("TapCombine", m + bytes([x[0] ^ 1]) + x[1:])))(sign(d, m)),
           "hybrid_03_first_component_invalid", bad, "only the secp256k1 signature is wrong; the second one commits to it as it is")
    custom(k03, lambda m: sign(d, m) + sign521(q2, tagged_hash("TapCombine", m + sign(d, m))),
           "hybrid_03_second_component_invalid", bad, "only the secp521r1 signature is wrong: it is from another key")

    def reverse(m):
        first = sign521(q, m)
        return first + sign(d, tagged_hash("TapCombine", m + first))

    custom(b"\x03" + qx + px, reverse, "hybrid_03_keys_and_signatures_reversed", bad,
           "keys, signatures and signing order are all secp521r1 first")
    custom(b"\x03" + qx + px, lambda m: sign_hybrid(d, q, m), "hybrid_03_keys_reversed", bad,
           "the signatures are in component order but the keys are not")
    custom(k03, lambda m: (lambda x: x[64:] + x[:64])(sign_hybrid(d, q, m)), "hybrid_03_signatures_reversed", bad,
           "the keys are in component order but the signatures are not")

    # One input checks two hybrid keys that share their secp256k1 component.
    k03b = b"\x03" + px + qx2
    pair = (W, push(k03) + b"\xad" + push(k03b) + b"\xac")

    def shared(second):
        s = Spend()
        n = s.add(p2mr_output_script(pair), [b"", b"", pair[1], bytes([W])])
        m1, m2 = (tagged_hash("TapSighash", s.message(n, 1, pair, b"", k)) for k in (k03, k03b))
        s.ins[n]["witness"][:2] = [second(m1, m2) + b"\x01", sign_hybrid(d, q, m1) + b"\x01"]
        return s, n

    emit("shared_component_two_signatures", *shared(lambda m1, m2: sign_hybrid(d, q2, m2)), None,
         "two 0x03 keys with the same secp256k1 component, each with its own signature")
    emit("shared_component_signature_reused", *shared(lambda m1, m2: sign_hybrid(d, q, m1)), bad,
         "the signature for the first key is used again for the second")
    emit("shared_component_first_part_reused",
         *shared(lambda m1, m2: sign(d, m1) + sign521(q2, tagged_hash("TapCombine", m2 + sign(d, m1)))), bad,
         "the secp256k1 part is taken from the signature for the first key; the second key's owner signs the rest")

    # Budget: an annex pads the witness to the exact cost, and to one unit less.
    for name, pubkey, make, cost in (
        ("secp521r1", k521, lambda m: sign521(q, m), 131),
        ("hybrid_03", k03, lambda m: sign_hybrid(d, q, m), 181),
    ):
        k, size = 1, cost
        while cost * k - size < 3:
            k += 1
            script = b"\x76" * (k - 1) + (push(pubkey) + b"\xad") * (k - 1) + push(pubkey) + b"\xac"
            size = 1 + len(ser_script(make(bytes(32)) + b"\x01")) + len(ser_script(script)) + 2
        for tag, left in (("exact", 0), ("short_by_one", -1)):
            annex = b"\x50" + bytes(cost * k - size + left - 2)
            lf = (W, script)
            s = Spend()
            n = s.add(p2mr_output_script(lf), [b"", script, bytes([W]), annex])
            msg = s.message(n, 1, lf, b"", pubkey)
            s.ins[n]["witness"][0] = make(tagged_hash("TapSighash", msg)) + b"\x01"
            assert 1 + sum(len(ser_script(e)) for e in s.ins[n]["witness"]) == cost * k + left
            emit(f"budget_{name}_{tag}", s, n, None if left == 0 else "signature operation budget exceeded",
                 f"{k} checks at {cost} units each with a witness of {cost * k + left} bytes", None if left else msg)

    # --- SHRINCS and its hybrids ----------------------------------------------------------------
    sh = named_key("shrincs a")
    k40 = b"\x40" + sh.pubkey

    custom(k40, lambda m: sh.sign(m, 0), "shrincs_stateful_shortest", None, "548 bytes: a leaf at depth 1")
    custom(k40, lambda m: sh.sign(m, 4), "shrincs_stateful_last_leaf", None,
           "leaf index 0 at the bottom of an unbalanced tree of depth 4", 0x83)
    wide = named_key("shrincs wide", BALANCED, 9)
    custom(b"\x40" + wide.pubkey, lambda m: wide.sign(m, 300), "shrincs_stateful_two_byte_index", None,
           "leaf 300 of a balanced tree of depth 9")
    deep = named_key("shrincs deep", depth=40)
    custom(b"\x40" + deep.pubkey, lambda m: deep.sign(m, 35), "shrincs_stateful_index_capped_at_four_bytes", None,
           "a leaf at depth 36: the index field stays at 4 bytes")
    custom(k40, lambda m: sh.sign(m, 0, skip_counters=1), "shrincs_stateful_later_counter", None,
           "the second valid grinding counter: signers must not use it, but verifiers accept it")
    custom(k40, lambda m: sh.sign(m, None), "shrincs_stateless", None, "5,777 bytes: the stateless path")

    custom(k40, lambda m: sh.sign(m, 0, b""), "shrincs_stateful_empty_context", bad, "the context must be bitcoin0")
    custom(k40, lambda m: sh.sign(m, None, b""), "shrincs_stateless_empty_context", bad, "the context must be bitcoin0")
    custom(k40, lambda m: sh.sign(m, 0, digit_sum=239), "shrincs_stateful_counter_with_another_sum", bad,
           "every hash is consistent, but the digits add up to 239 instead of 240")
    for counter, name in ((1, "stateful"), (None, "stateless")):
        custom(k40, lambda m, c=counter: sh.sign(m, c)[:-1] + bytes([sh.sign(m, c)[-1] ^ 1]),
               f"shrincs_{name}_wrong_merkle_node", bad, "one bit of the last node of the Merkle path is flipped")
    custom(k40, lambda m: sh.sign(m, 0) + bytes(16), "shrincs_stateful_extra_node", bad,
           "one more 16-byte node than the leaf height allows")
    custom(k40, lambda m: sh.sign(m, None) + b"\x00", "shrincs_stateless_trailing_byte", bad, "5,778 bytes")
    custom(k40, lambda m: b"", "shrincs_empty_signature_body", bad, "the signature is only a hash type byte")
    out = sh.out_of_range()
    custom(b"\x40" + out.pubkey, lambda m: out.sign(m, 0), "shrincs_stateful_index_out_of_range", bad,
           "leaf index 2 at depth 1: every hash is consistent, only the range check fails")
    for name, swapped, counter in (
        ("stateful_not_bound_to_stateless_root", sh.pk_seed + bytes(16) + sh.sf_root, 0),
        ("stateless_not_bound_to_stateful_root", sh.pk_seed + sh.sl_root + bytes(16), None),
    ):
        custom(b"\x40" + swapped, lambda m, c=counter: sh.sign(m, c), f"shrincs_{name}", bad,
               "the unused root in the public key is not the one that the signature commits to")

    def chain_of(*signers):
        """Component signatures in order, each one over TapCombine of what came before."""
        def make(m):
            body = b""
            for signer in signers:
                part = signer(m)
                body, m = body + part, tagged_hash("TapCombine", m + part)
            return body
        return make

    c1, c2 = (lambda m: sign(d, m)), (lambda m: sign521(q, m))
    c40, c40s = (lambda m: sh.sign(m, 1)), (lambda m: sh.sign(m, None))
    k41, k42, k43 = b"\x41" + px + sh.pubkey, b"\x42" + qx + sh.pubkey, b"\x43" + px + qx + sh.pubkey
    custom(k41, chain_of(c1, c40), "hybrid_41", None, "secp256k1 and SHRINCS")
    custom(k42, chain_of(c2, c40), "hybrid_42", None, "secp521r1 and SHRINCS")
    custom(k43, chain_of(c1, c2, c40), "hybrid_43", None, "secp256k1, secp521r1 and SHRINCS")
    custom(k43, chain_of(c1, c2, c40s), "hybrid_43_stateless", None,
           "5,973 bytes: the largest signature that Wayscript defines")
    custom(k41, lambda m: c1(m) + c40(m), "hybrid_41_shrincs_signs_the_sighash", bad,
           "SHRINCS must sign TapCombine(sighash || first signature)")
    custom(k43, lambda m: (lambda two: two + c40(tagged_hash("TapCombine", m + two[:64])))(chain_of(c1, c2)(m)),
           "hybrid_43_shrincs_skips_the_second_component", bad, "SHRINCS commits to the first signature only")
    custom(k41, chain_of(lambda m: sign(d + 1, m), c40), "hybrid_41_first_component_invalid", bad,
           "only the secp256k1 signature is wrong; the SHRINCS one commits to it as it is")
    custom(b"\x41" + sh.pubkey + px, chain_of(c40, c1), "hybrid_41_reversed", bad,
           "keys, signatures and signing order are all SHRINCS first")

    # A SHRINCS signature is a large element: it can be used by one check only.
    twice = (W, b"\x76" + push(k40) + b"\xad" + push(k40) + b"\xac")
    s = Spend()
    n = s.add(p2mr_output_script(twice), [b"", twice[1], bytes([W])])
    s.ins[n]["witness"][0] = sh.sign(tagged_hash("TapSighash", s.message(n, 1, twice, b"", k40)), 0) + b"\x01"
    emit("shrincs_signature_duplicated", s, n, "large element read or copied", "OP_DUP on a 549-byte signature")

    # Budget: SHRINCS costs its size. Many cheap checks use up the rest.
    k = 1
    while True:
        script = push(k40) + b"\xad" + b"\x76" * (k - 1) + (push(pk) + b"\xad") * (k - 1) + checksig
        size = 1 + 3 + 549 + 1 + 65 + len(ser_script(script)) + 2
        if 548 + 50 * k - size >= 3:
            break
        k += 1
    for tag, left in (("exact", 0), ("short_by_one", -1)):
        annex = b"\x50" + bytes(548 + 50 * k - size + left - 2)
        lf = (W, script)
        s = Spend()
        n = s.add(p2mr_output_script(lf), [b"", b"", script, bytes([W]), annex])
        s.ins[n]["witness"][:2] = [
            sign(d, tagged_hash("TapSighash", s.message(n, 1, lf, b"", pk))) + b"\x01",
            sh.sign(tagged_hash("TapSighash", s.message(n, 1, lf, b"", k40)), 0) + b"\x01",
        ]
        assert 1 + sum(len(ser_script(e)) for e in s.ins[n]["witness"]) == 548 + 50 * k + left
        emit(f"budget_shrincs_{tag}", s, n, None if left == 0 else "signature operation budget exceeded",
             f"a 548-byte SHRINCS signature and {k} secp256k1 checks with a witness of {548 + 50 * k + left} bytes")

    # Threshold with OP_CHECKSIGADD.
    d2, px2 = key("b")
    pk2 = b"\x01" + px2
    multi = (W, push(pk) + b"\xac" + push(pk2) + b"\xba" + b"\x52\x9c")
    s = Spend()
    n = s.add(p2mr_output_script(multi), [b"", b"", multi[1], bytes([W])])
    sigs = [sign(sk, tagged_hash("TapSighash", s.message(n, 1, multi, b"", p))) + b"\x01" for sk, p in ((d2, pk2), (d, pk))]
    s.ins[n]["witness"][:2] = sigs
    emit("checksigadd_two_of_two", s, n, None, "two secp256k1 keys with OP_CHECKSIG and OP_CHECKSIGADD")
    s.ins[n]["witness"][:2] = [b"", sigs[1]]
    emit("checksigadd_one_of_two", s, n, "script evaluated to false", "an empty second signature leaves the count at 1")

    # --- The other opcodes ------------------------------------------------------------------------
    for name, script, stack, error, comment in cases():
        simple(name, (W, script), stack, error, comment)

    # Signers for the scripts below: secp256k1, secp521r1 and SHRINCS keys, and a hybrid.
    signers = {pk: c1, pk2: lambda m: sign(d2, m), k521: c2, k40: c40, k41: chain_of(c1, c40)}

    def spend(name, script, stack, error, why, version=2, locktime=0, sequence=0xFFFFFFFD):
        """A (pubkey, codesep_pos) pair in ``stack`` stands for the signature of that key."""
        lf = (W, script)
        s = Spend()
        s.version, s.locktime = version, locktime
        n = s.add(p2mr_output_script(lf))
        s.ins[n]["sequence"] = sequence
        s.ins[n]["witness"] = [
            e if isinstance(e, bytes)
            else signers[e[0]](tagged_hash("TapSighash", s.message(n, 1, lf, b"", *e))) + b"\x01"
            for e in stack
        ] + [script, bytes([W])]
        emit(name, s, n, error, why)

    none = 0xFFFFFFFF

    # OP_CODESEPARATOR: the position counts opcodes, and a push is one opcode.
    after = asm(A_PUSH, "DROP CODESEPARATOR", pk, "CHECKSIG")
    spend("codeseparator", after, [(pk, 2)], None, "OP_CODESEPARATOR is opcode 2: a push of 80 bytes is one opcode")
    spend("codeseparator_byte_position", after, [(pk, 83)], bad, "the signature commits to the byte offset 83")
    spend("codeseparator_ignored", after, [(pk, none)], bad, "the signature commits to 0xffffffff, as if there were none")
    spend("codeseparator_after_the_check", asm(pk, "CHECKSIG CODESEPARATOR"), [(pk, none)], None,
          "only an OP_CODESEPARATOR that has run counts")
    spend("codeseparator_last_of_two", asm("CODESEPARATOR CODESEPARATOR", pk, "CHECKSIG"), [(pk, 1)], None, "the last one counts")
    spend("codeseparator_unexecuted", asm("CODESEPARATOR", 0, "IF CODESEPARATOR ENDIF", pk, "CHECKSIG"), [(pk, 0)], None,
          "the second one is in a branch that does not run")
    spend("codeseparator_per_signature", asm(pk, "CHECKSIGVERIFY CODESEPARATOR", k40, "CHECKSIG"), [(k40, 2), (pk, none)], None,
          "a signature on each side of OP_CODESEPARATOR")
    spend("codeseparator_hybrid", asm("CODESEPARATOR", k41, "CHECKSIG"), [(k41, 0)], None, "secp256k1 and SHRINCS after OP_CODESEPARATOR")

    # Timelocks.
    late = "unsatisfied locktime"
    for name, want, error, why, kw in (
        ("cltv_height", 500, None, "nLockTime is the required height", {"locktime": 500}),
        ("cltv_height_too_early", 501, late, "one block short", {"locktime": 500}),
        ("cltv_time_against_height", 500_000_000, late, "a time is not compared with a height", {"locktime": 499_999_999}),
        ("cltv_height_against_time", 500, late, "a height is not compared with a time", {"locktime": 500_000_000}),
        ("cltv_final_sequence", 500, late, "nSequence 0xffffffff turns nLockTime off", {"locktime": 500, "sequence": none}),
        ("cltv_negative", -1, "negative locktime", "negative operand", {"locktime": 500}),
        ("cltv_five_bytes", none, None, "0xffffffff takes five bytes as a script number", {"locktime": none}),
    ):
        spend(name, asm(want, "CLTV DROP", 1), [], error, why, **kw)
    spend("cltv_six_bytes", asm(b"\x01" + bytes(5), "CLTV DROP", 1), [], "invalid script number", "operands have at most five bytes", locktime=500)
    spend("cltv_empty_stack", asm("CLTV", 1), [], "not enough stack elements", "no operand", locktime=500)
    minutes = 1 << 22
    for name, want, error, why, kw in (
        ("csv_blocks", 144, None, "nSequence is the required number of blocks", {"sequence": 144}),
        ("csv_blocks_too_early", 145, late, "one block short", {"sequence": 144}),
        ("csv_time", minutes | 7, None, "a relative time", {"sequence": minutes | 8}),
        ("csv_time_against_blocks", minutes | 7, late, "a time is not compared with blocks", {"sequence": 8}),
        ("csv_version_1", 144, late, "a transaction of version 1 has no relative locktime", {"sequence": 144, "version": 1}),
        ("csv_disabled_in_input", 144, late, "bit 31 of nSequence turns the relative locktime off", {"sequence": 1 << 31 | 144}),
        ("csv_disabled_in_operand", 1 << 31 | 145, None, "bit 31 of the operand makes OP_CSV do nothing", {"sequence": 0}),
        ("csv_other_bits_ignored", 1 << 16 | 144, None, "only the type bit and the low 16 bits are compared", {"sequence": 144}),
        ("csv_negative", -1, "negative locktime", "negative operand", {"sequence": 144}),
    ):
        spend(name, asm(want, "CSV DROP", 1), [], error, why, **kw)
    for op in ("CLTV", "CSV"):
        spend(f"large_element_{op.lower()}", asm(f"{op} DROP", 1), [bytes(521)], "large element read or copied",
              f"OP_{op} reads its operand", locktime=500, sequence=144)

    # Miniscript fragments with keys of the new types. Signatures of more than 520 bytes are moved
    # by the wrappers s: and a:, and measured by j:.
    digest = hashlib.sha256(b"p" * 32).digest()
    hashlock = asm("SIZE", 32, "EQUALVERIFY SHA256", digest)
    both = asm(k40, "CHECKSIG SWAP", k521, "CHECKSIG BOOLAND")
    spend("miniscript_and_b_s", both, [(k521, none), (k40, none)], None, "and_b(pk(SHRINCS),s:pk(secp521r1))")
    spend("miniscript_and_b_s_large", asm(k521, "CHECKSIG SWAP", k40, "CHECKSIG BOOLAND"), [(k40, none), (k521, none)], None,
          "and_b(pk(secp521r1),s:pk(SHRINCS)): s: swaps a large signature")
    spend("miniscript_and_b_a_large", asm(k521, "CHECKSIG TOALTSTACK", k40, "CHECKSIG FROMALTSTACK BOOLAND"), [(k40, none), (k521, none)],
          None, "and_b(pk(secp521r1),a:pk(SHRINCS))")
    recovery = asm(k40, "CHECKSIG IFDUP NOTIF", k521, "CHECKSIGVERIFY", 144, "CSV ENDIF")
    spend("miniscript_or_d_first", recovery, [(k40, none)], None, "or_d(pk(SHRINCS),and_v(v:pk(secp521r1),older(144))): first key")
    spend("miniscript_or_d_recovery", recovery, [(k521, none), b""], None, "the recovery key after 144 blocks", sequence=144)
    spend("miniscript_or_d_recovery_too_early", recovery, [(k521, none), b""], late, "the recovery key after 143 blocks", sequence=143)
    choice = asm("IF", k41, "CHECKSIG ELSE", 500, "CLTV VERIFY", pk2, "CHECKSIG ENDIF")
    spend("miniscript_or_i_first", choice, [(k41, none), TRUE], None, "or_i(pk(hybrid),and_v(v:after(500),pk(secp256k1))): first branch")
    spend("miniscript_or_i_second", choice, [(pk2, none), b""], None, "second branch", locktime=500)
    spend("miniscript_or_i_wrong_branch", choice, [(pk2, none), TRUE], bad, "a secp256k1 signature for the hybrid key: no bytes are left for SHRINCS")
    htlc = asm(k40, "CHECKSIGVERIFY") + hashlock + asm("EQUAL")
    spend("miniscript_hashlock", htlc, [b"p" * 32, (k40, none)], None, "and_v(v:pk(SHRINCS),sha256(H))")
    spend("miniscript_hashlock_wrong_preimage", htlc, [b"q" * 32, (k40, none)], "script evaluated to false", "another preimage")
    spend("miniscript_hashlock_long_preimage", htlc, [b"p" * 33, (k40, none)], "verify failed", "33 bytes")
    optional = asm("SIZE 0NOTEQUAL IF", k40, "CHECKSIGVERIFY", 1, "ENDIF")
    spend("miniscript_j_large", optional, [(k40, none)], None, "jtv:pk(SHRINCS): OP_SIZE measures the large signature")
    pkh = asm("DUP HASH160", hash160(k40), "EQUALVERIFY CHECKSIG")
    spend("miniscript_pk_h", pkh, [(k40, none), k40], None, "pkh(SHRINCS): the public key is not a large element")
    quorum = asm(k40, "CHECKSIG", k521, "CHECKSIGADD", pk, "CHECKSIGADD", 2, "NUMEQUAL")
    spend("miniscript_multi_a", quorum, [(pk, none), b"", (k40, none)], None, "multi_a(2,SHRINCS,secp521r1,secp256k1) with the first and the last key")
    spend("miniscript_multi_a_one_signature", quorum, [b"", b"", (k40, none)], "script evaluated to false", "one signature of two")
    spend("miniscript_thresh", asm(k40, "CHECKSIG SWAP", k521, "CHECKSIG ADD SWAP", pk, "CHECKSIG ADD", 2, "EQUAL"),
          [(pk, none), b"", (k40, none)], None, "thresh(2,pk(SHRINCS),s:pk(secp521r1),s:pk(secp256k1))")
    for count, error in ((b"\x01\x00\x00\x00", None), (b"\x01\x00\x00\x00\x00", "invalid script number")):
        spend(f"checksigadd_counter_{len(count)}_bytes", asm(count, pk, "CHECKSIGADD", 2, "NUMEQUAL"), [(pk, none)], error,
              "the counter is a script number of at most four bytes")
    assert len({v["id"] for v in vectors}) == len(vectors)
    return vectors


def run(vectors: list) -> list:
    """Validate every vector; return the ones whose verdict or error differs."""
    failures = []
    for v in vectors:
        tx = Tx.parse(bytes.fromhex(v["tx"]))
        prevouts = [(p["amountSats"], bytes.fromhex(p["scriptPubKey"])) for p in v["prevouts"]]
        try:
            waystone.validate_input(tx, v["txinIndex"], prevouts)
            got = None
        except waystone.ValidationError as e:
            got = str(e)
        if got != v.get("error"):
            failures.append({"id": v["id"], "got": got, "want": v.get("error")})
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("path", type=Path, nargs="?")
    ap.add_argument("--write", type=Path)
    a = ap.parse_args()
    if a.write:
        doc = {
            "status": "Unofficial. Generator and validator by one author; docs/waystone.md lists runs by other implementations.",
            "drafts": DRAFTS,
            "vectors": build(),
        }
        a.write.write_text(json.dumps(doc, indent=1) + "\n")
    path = a.path or a.write or DEFAULT_PATH
    vectors = json.loads(path.read_text())["vectors"]
    failures = run(vectors)
    for f in failures:
        print("DIFF", f)
    valid = sum(v["valid"] for v in vectors)
    print(f"{len(vectors) - len(failures)}/{len(vectors)} Waystone vectors agree ({valid} valid, {len(vectors) - valid} invalid)")
    return 1 if failures or not vectors else 0


if __name__ == "__main__":
    sys.exit(main())
