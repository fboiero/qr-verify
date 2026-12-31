"""SHRINCS key generation and signing, for test vectors only.

Written from the text of the draft BIP 363. It keeps no state, is not constant time and is slow:
never use it for funds. ``qrverify.shrincs`` does not depend on this module.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
from typing import Callable, List, Optional, Tuple

from . import shrincs as v

SL_WOTS_PRF, SL_FORS_PRF, SF_WOTS_PRF = 5, 6, 21
UNBALANCED, BALANCED = 0, 1


def _merkle(leaves: List[bytes], first: int, parent: Callable) -> List[List[bytes]]:
    """All levels of a balanced tree whose leftmost leaf has index ``first``."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        below, up = levels[-1], len(levels)
        levels.append([parent(up, (first >> up) + i, below[2 * i] + below[2 * i + 1]) for i in range(len(below) // 2)])
    return levels


def _path(levels: List[List[bytes]], i: int) -> bytes:
    return b"".join(level[(i >> up) ^ 1] for up, level in enumerate(levels[:-1]))


class Key:
    """A SHRINCS test key: a 48-byte seed and an FXMSS structure (shape, depth)."""

    def __init__(self, seed: bytes, shape: int = UNBALANCED, depth: int = 4):
        assert len(seed) == 48 and shape in (UNBALANCED, BALANCED) and 0 < depth <= (255, 32)[shape]
        self.sk_seed, self.sk_prf, self.pk_seed = seed[:16], seed[16:32], seed[32:]
        self.shape, self.depth = shape, depth
        self.h = v.Tweaked(self.pk_seed)
        self.sl_root = self._layer_tree(v.LAYERS - 1, 0)[-1][0]
        self.nodes = {}
        self._stateful_tree()
        self.sf_root = self.nodes[v.SF_ROOT_HEIGHT, 0]
        self.pubkey = self.pk_seed + self.sl_root + self.sf_root
        self.seckey = (self.sk_seed + self.sk_prf + self.pk_seed + self.sl_root
                       + bytes([shape, depth]) + self.sf_root)

    def _prf(self, height: int, index: int, kind: int, a: int, b: int, c: int) -> bytes:
        return self.h(height, index, kind, a, b, c, self.sk_seed)

    # --- stateful component ---

    def _sf_chain(self, height: int, index: int, chain: int, stop: int) -> bytes:
        node = self._prf(height, index, SF_WOTS_PRF, self.shape << 24 | self.depth << 16, chain, 0)
        for step in range(stop):
            node = self.h(height, index, v.SF_WOTS_HASH, 0, chain, step, node)
        return node

    def _sf_leaf(self, height: int, index: int) -> bytes:
        tips = b"".join(self._sf_chain(height, index, c, 15) for c in range(v.SF_CHAINS))
        return self.h(height, index, v.SF_WOTS_PK, 0, 0, 0, tips)

    def _sf_parent(self, height: int, index: int) -> None:
        pair = self.nodes[height - 1, 2 * index] + self.nodes[height - 1, 2 * index + 1]
        self.nodes[height, index] = self.h(height, index, v.SF_TREE, 0, 0, 0, pair)

    def _stateful_tree(self) -> None:
        bottom = v.SF_ROOT_HEIGHT - self.depth
        if self.shape == BALANCED:
            for i in range(2**self.depth):
                self.nodes[bottom, i] = self._sf_leaf(bottom, i)
        else:
            self.nodes[bottom, 0] = self._sf_leaf(bottom, 0)
            for height in range(bottom, v.SF_ROOT_HEIGHT):
                self.nodes[height, 1] = self._sf_leaf(height, 1)
        for height in range(bottom + 1, v.SF_ROOT_HEIGHT + 1):
            for i in range(2 ** (v.SF_ROOT_HEIGHT - height) if self.shape == BALANCED else 1):
                self._sf_parent(height, i)

    def leaf_position(self, counter: Optional[int]) -> Optional[Tuple[int, int]]:
        """(height, index) of the leaf for a state counter, or None for the stateless path."""
        if counter is None:
            return None
        if self.shape == BALANCED:
            return (255 - self.depth, counter) if counter < 2**self.depth else None
        if counter < self.depth:
            return 254 - counter, 1
        return (255 - self.depth, 0) if counter == self.depth else None

    def sign(self, msg: bytes, counter: Optional[int], ctx: bytes = v.CTX_WAYSCRIPT,
             opt_rand: Optional[bytes] = None, skip_counters: int = 0, digit_sum: int = v.SF_DIGIT_SUM) -> bytes:
        """``shrincs_sign``. For test vectors, ``skip_counters`` returns a later grinding counter than
        the first valid one, and ``digit_sum`` accepts counters with another (forbidden) sum."""
        position = self.leaf_position(counter)
        if position is None:
            return b"\xff" + self._sign_stateless(msg, ctx, opt_rand or self.pk_seed)
        height, index = position
        leaf = bytes([height]) + index.to_bytes(8, "big")
        bound = bytes([0, len(ctx)]) + ctx + self.sl_root + msg
        r = hmac.new(self.sk_prf + b"\xff" * 48, self.pk_seed + leaf + bound, hashlib.sha256).digest()[:16]
        digest = v.stateful_digest(r, self.pubkey, height, index, ctx, msg)
        for grind in range(2**16):
            digits = v._nibbles(self.h.grind(height, index, digest, grind))
            if sum(digits) == digit_sum:
                if skip_counters == 0:
                    break
                skip_counters -= 1
        else:
            raise ValueError("no grinding counter found")
        chains = b"".join(self._sf_chain(height, index, c, d) for c, d in enumerate(digits))
        depth = v.SF_ROOT_HEIGHT - height
        path = b"".join(self.nodes[height + up, (index >> up) ^ 1] for up in range(depth))
        index_bytes = index.to_bytes((min(depth, v.SF_INDEX_BITS) + 7) // 8, "big")
        return bytes([height]) + r + index_bytes + grind.to_bytes(2, "big") + chains + path

    def out_of_range(self) -> "Key":
        """A depth-1 key whose tree sits at index 1 of the root layer, which no valid tree does.

        Its only leaf has index 2, out of range at depth 1, but the hashes are consistent.
        """
        other = object.__new__(Key)
        other.__dict__.update(self.__dict__, nodes={(254, i): self._sf_leaf(254, i) for i in (2, 3)})
        other._sf_parent(255, 1)
        other.sf_root = other.nodes[255, 1]
        other.pubkey = self.pk_seed + self.sl_root + other.sf_root
        other.leaf_position = lambda counter: (254, 2)
        return other

    # --- stateless component ---

    def _sl_chain(self, layer: int, tree: int, leaf: int, chain: int, stop: int) -> bytes:
        node = self._prf(layer, tree, SL_WOTS_PRF, leaf, chain, 0)
        for step in range(stop):
            node = self.h(layer, tree, v.SL_WOTS_HASH, leaf, chain, step, node)
        return node

    def _layer_tree(self, layer: int, tree: int) -> List[List[bytes]]:
        leaves = []
        for leaf in range(2**v.LAYER_HEIGHT):
            tips = b"".join(self._sl_chain(layer, tree, leaf, c, 15) for c in range(v.SL_CHAINS))
            leaves.append(self.h(layer, tree, v.SL_WOTS_PK, leaf, 0, 0, tips))
        return _merkle(leaves, 0, lambda up, i, pair: self.h(layer, tree, v.SL_XMSS_TREE, 0, up, i, pair))

    def _sign_stateless(self, msg: bytes, ctx: bytes, opt_rand: bytes) -> bytes:
        bound = bytes([0, len(ctx)]) + ctx + self.sf_root + msg
        r = hmac.new(self.sk_prf, opt_rand + bound, hashlib.sha256).digest()[:16]
        digest = v.stateless_digest(r, self.pubkey, ctx, msg)
        tree = int.from_bytes(digest[17:22], "big") % 2 ** (v.LAYER_HEIGHT * (v.LAYERS - 1))
        leaf = int.from_bytes(digest[22:24], "big") % 2**v.LAYER_HEIGHT
        out, roots = [r], b""
        for t, chosen in enumerate(v.fors_indexes(digest)):
            first = t << v.FORS_HEIGHT
            secrets = [self._prf(0, tree, SL_FORS_PRF, leaf, 0, first + i) for i in range(2**v.FORS_HEIGHT)]
            leaves = [self.h(0, tree, v.SL_FORS_TREE, leaf, 0, first + i, s) for i, s in enumerate(secrets)]
            levels = _merkle(leaves, first,
                             lambda up, i, pair: self.h(0, tree, v.SL_FORS_TREE, leaf, up, i, pair))
            out += [secrets[chosen], _path(levels, chosen)]
            roots += levels[-1][0]
        node = self.h(0, tree, v.SL_FORS_ROOTS, leaf, 0, 0, roots)
        for layer in range(v.LAYERS):
            digits = v.checksummed_digits(node)
            levels = self._layer_tree(layer, tree)
            out += [self._sl_chain(layer, tree, leaf, c, d) for c, d in enumerate(digits)]
            out.append(_path(levels, leaf))
            node = levels[-1][0]
            leaf, tree = tree % 2**v.LAYER_HEIGHT, tree >> v.LAYER_HEIGHT
        assert node == self.sl_root
        return b"".join(out)


@functools.lru_cache(maxsize=None)
def named_key(name: str, shape: int = UNBALANCED, depth: int = 4) -> Key:
    """A public test key derived from a name."""
    return Key(hashlib.sha512(b"qr-verify waystone test key " + name.encode()).digest()[:48], shape, depth)
