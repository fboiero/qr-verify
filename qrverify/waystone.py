"""Executable specification of Waystone P2MR spends.

Written from the text of three drafts published on 30 December 2026, and of BIP 363 (SHRINCS):

- BIP Waystone, https://github.com/BitcoinWaystone/bips/pull/2 (e656aaba)
- BIP Wayscript, https://github.com/BitcoinWaystone/bips/pull/1 (4e627caf)
- BIP Schnorr Signatures for secp521r1, https://github.com/BitcoinWaystone/bips/pull/3 (32ad5511)

The P2MR layer is complete: witness shape, annex, control block, Merkle root and undefined leaf
versions. Leaf version 0xc2 runs every opcode of Wayscript (``wayscript.py``), with the new
signature message, the signature operation budget and the key type rules. secp256k1, secp521r1
and SHRINCS signatures and their hybrids are verified.

The drafts do not define error names. The ones here are descriptive and not normative.
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from . import bip340, schnorr521, shrincs, wayscript
from .p2mr import (
    ANNEX_TAG,
    MAX_PATH_NODES,
    ValidationError,
    is_p2mr,
    tagged_hash,
    tapbranch_hash,
    tapleaf_hash,
)
from .tx import Prevout, Tx, compact_size, ser_bytes, sha256

WAYSCRIPT_LEAF_VERSION = 0xC2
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
    codesep: int = wayscript.NO_CODESEPARATOR,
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
    return m + pubkey + codesep.to_bytes(4, "little")


class _Context:
    """What a signature opcode needs to know about the input being validated."""

    def __init__(self, tx, index, prevouts, leaf_hash, merkle_path, budget):
        self.tx, self.index, self.prevouts = tx, index, prevouts
        self.leaf_hash, self.merkle_path, self.budget = leaf_hash, merkle_path, budget

    def check(self, pubkey: bytes, sig: bytes, codesep: int) -> None:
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
            self.tx, self.index, self.prevouts, hash_type, self.leaf_hash, self.merkle_path, pubkey, codesep
        )
        m = tagged_hash("TapSighash", msg)
        for c in components:
            size = SIG_SIZE.get(c, len(body))
            pk, key_data = key_data[: KEY_SIZE[c]], key_data[KEY_SIZE[c] :]
            sig_c, body = body[:size], body[size:]
            if c == SHRINCS:
                ok = shrincs.verify(pk, m, sig_c)
            else:
                ok = bip340.verify(m, pk, sig_c) if c == SECP256K1 else schnorr521.verify(pk, m, sig_c)
            if not ok:
                raise ValidationError("invalid signature")
            m = tagged_hash("TapCombine", m + sig_c)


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
    wayscript.execute(script, stack, _Context(tx, index, prevouts, leaf_hash, path, budget))
