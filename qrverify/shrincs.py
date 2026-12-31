"""SHRINCS signature verification, written from the text of the draft BIP 363.

Text: https://github.com/SHRINCS/shrincs-bip at 996038b9, whose verification rules are those of
bitcoin/bips #2407 (19e39029). Verification only.
"""

from __future__ import annotations

import hashlib
from typing import List

N = 16
CTX_WAYSCRIPT = b"bitcoin0"

# Address types.
SL_WOTS_HASH, SL_WOTS_PK, SL_XMSS_TREE, SL_FORS_TREE, SL_FORS_ROOTS = 0, 1, 2, 3, 4
SF_WOTS_HASH, SF_WOTS_PK, SF_TREE, SF_GRIND = 16, 17, 18, 22

# Stateful component (FXMSS with WOTS+C).
SF_ROOT_HEIGHT = 255
SF_INDEX_BITS = 32
SF_CHAINS = 32
SF_DIGIT_SUM = 240

# Stateless component (SLH-DSA with a custom parameter set).
LAYERS = 5
LAYER_HEIGHT = 9
FORS_TREES = 10
FORS_HEIGHT = 13
SL_CHAINS = 35
FORS_SIZE = N * FORS_TREES * (FORS_HEIGHT + 1)
LAYER_SIZE = N * (SL_CHAINS + LAYER_HEIGHT)
SL_SIZE = N + FORS_SIZE + LAYERS * LAYER_SIZE  # 5,776 bytes, without the indicator byte


def _sha(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


class Tweaked:
    """The tweakable hashes of one public seed: the same function for every input length."""

    def __init__(self, pk_seed: bytes):
        self.pk_seed = pk_seed
        self._mid = hashlib.sha256(pk_seed + bytes(48))

    def __call__(self, height: int, index: int, kind: int, a: int, b: int, c: int, data: bytes) -> bytes:
        h = self._mid.copy()
        h.update(
            bytes([height]) + index.to_bytes(8, "big") + bytes([kind])
            + a.to_bytes(4, "big") + b.to_bytes(4, "big") + c.to_bytes(4, "big") + data
        )
        return h.digest()[:N]

    def grind(self, height: int, index: int, digest: bytes, counter: int) -> bytes:
        """H_grind: only the first 10 bytes of the address are hashed."""
        h = self._mid.copy()
        h.update(bytes([height]) + index.to_bytes(8, "big") + bytes([SF_GRIND]) + digest + bytes(8)
                 + counter.to_bytes(2, "big"))
        return h.digest()[:N]


def _split(data: bytes) -> List[bytes]:
    return [data[i : i + N] for i in range(0, len(data), N)]


def _nibbles(data: bytes) -> List[int]:
    return [d for byte in data for d in (byte >> 4, byte & 15)]


def _climb(node: bytes, index: int, path: List[bytes], parent) -> bytes:
    """Merkle root from a node; ``parent(level, index, children)`` hashes one pair."""
    for level, sibling in enumerate(path, 1):
        pair = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = parent(level, index, pair)
    return node


def stateful_digest(r: bytes, pk: bytes, height: int, index: int, ctx: bytes, msg: bytes) -> bytes:
    """H_msg_sf over the message bound to the context and to the stateless root."""
    leaf = bytes([height]) + index.to_bytes(8, "big")
    bound = bytes([0, len(ctx)]) + ctx + pk[16:32] + msg
    return _sha(r, pk[:16], _sha(r, pk[:16], pk[32:48], leaf, bound), leaf)


def stateless_digest(r: bytes, pk: bytes, ctx: bytes, msg: bytes) -> bytes:
    """H_msg_sl over the message bound to the context and to the stateful root."""
    bound = bytes([0, len(ctx)]) + ctx + pk[32:48] + msg
    return _sha(r, pk[:16], _sha(r, pk[:16], pk[16:32], bound), bytes(4))


def checksummed_digits(node: bytes) -> List[int]:
    """WOTS-TW: 32 message digits and a 3-digit checksum."""
    digits = _nibbles(node)
    checksum = 15 * len(digits) - sum(digits)
    return digits + [checksum >> 8, checksum >> 4 & 15, checksum & 15]


def fors_indexes(digest: bytes) -> List[int]:
    bits = int.from_bytes(digest[:17], "big") >> (8 * 17 - FORS_TREES * FORS_HEIGHT)
    return [bits >> FORS_HEIGHT * (FORS_TREES - 1 - i) & (2**FORS_HEIGHT - 1) for i in range(FORS_TREES)]


def _verify_stateful(msg: bytes, sig: bytes, ctx: bytes, pk: bytes) -> bool:
    height = sig[0]
    depth = SF_ROOT_HEIGHT - height
    index_size = (min(depth, SF_INDEX_BITS) + 7) // 8
    if len(sig) != 1 + N + index_size + 2 + N * (SF_CHAINS + depth):
        return False
    r, rest = sig[1:17], sig[17:]
    index = int.from_bytes(rest[:index_size], "big")
    if index >> depth:
        return False
    counter = int.from_bytes(rest[index_size : index_size + 2], "big")
    nodes = _split(rest[index_size + 2 :])

    h = Tweaked(pk[:16])
    digits = _nibbles(h.grind(height, index, stateful_digest(r, pk, height, index, ctx, msg), counter))
    if sum(digits) != SF_DIGIT_SUM:
        return False
    tips = []
    for chain, (node, digit) in enumerate(zip(nodes, digits)):
        for step in range(digit, 15):
            node = h(height, index, SF_WOTS_HASH, 0, chain, step, node)
        tips.append(node)
    leaf = h(height, index, SF_WOTS_PK, 0, 0, 0, b"".join(tips))
    path = nodes[SF_CHAINS : SF_CHAINS + depth]
    root = _climb(leaf, index, path, lambda up, i, pair: h(height + up, i, SF_TREE, 0, 0, 0, pair))
    return root == pk[32:48]


def _verify_stateless(msg: bytes, sig: bytes, ctx: bytes, pk: bytes) -> bool:
    if len(sig) != SL_SIZE:
        return False
    digest = stateless_digest(sig[:N], pk, ctx, msg)
    tree = int.from_bytes(digest[17:22], "big") % 2 ** (LAYER_HEIGHT * (LAYERS - 1))
    leaf = int.from_bytes(digest[22:24], "big") % 2**LAYER_HEIGHT

    h = Tweaked(pk[:16])
    fors = _split(sig[N : N + FORS_SIZE])
    roots = []
    for t, chosen in enumerate(fors_indexes(digest)):
        secret, *path = fors[t * (FORS_HEIGHT + 1) : (t + 1) * (FORS_HEIGHT + 1)]
        i = (t << FORS_HEIGHT) + chosen
        node = h(0, tree, SL_FORS_TREE, leaf, 0, i, secret)
        roots.append(_climb(node, i, path, lambda up, j, pair: h(0, tree, SL_FORS_TREE, leaf, up, j, pair)))
    node = h(0, tree, SL_FORS_ROOTS, leaf, 0, 0, b"".join(roots))

    for layer in range(LAYERS):
        start = N + FORS_SIZE + layer * LAYER_SIZE
        nodes = _split(sig[start : start + LAYER_SIZE])
        tips = []
        for chain, (value, digit) in enumerate(zip(nodes, checksummed_digits(node))):
            for step in range(digit, 15):
                value = h(layer, tree, SL_WOTS_HASH, leaf, chain, step, value)
            tips.append(value)
        node = h(layer, tree, SL_WOTS_PK, leaf, 0, 0, b"".join(tips))
        node = _climb(node, leaf, nodes[SL_CHAINS:],
                      lambda up, j, pair: h(layer, tree, SL_XMSS_TREE, 0, up, j, pair))
        leaf, tree = tree % 2**LAYER_HEIGHT, tree >> LAYER_HEIGHT
    return node == pk[16:32]


def verify(pubkey: bytes, msg: bytes, sig: bytes, ctx: bytes = CTX_WAYSCRIPT) -> bool:
    """``shrincs_verify`` of BIP 363."""
    if len(ctx) > 255 or len(pubkey) != 48 or not sig:
        return False
    if sig[0] == SF_ROOT_HEIGHT:
        return _verify_stateless(msg, sig[1:], ctx, pubkey)
    return _verify_stateful(msg, sig, ctx, pubkey)
