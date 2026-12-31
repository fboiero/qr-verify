"""Schnorr signature verification for secp521r1, written from the text of the draft BIP.

Draft: https://github.com/BitcoinWaystone/bips/pull/3 (32ad5511). Pure Python and not constant
time: verification only, never use it to sign with secrets.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .bip340 import tagged_hash

P = 2**521 - 1
N = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
G = (
    0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
)
INFINITY = (1, 1, 0)

Affine = Tuple[int, int]


def _double(p):
    x, y, z = p
    if z == 0:
        return INFINITY  # the order is odd, so no point has y = 0
    zz, yy = z * z % P, y * y % P
    s = 4 * x * yy % P
    m = 3 * (x - zz) * (x + zz) % P
    nx = (m * m - 2 * s) % P
    return nx, (m * (s - nx) - 8 * yy * yy) % P, 2 * y * z % P


def _add(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    (x1, y1, z1), (x2, y2, z2) = p, q
    a, b = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * b % P, x2 * a % P
    s1, s2 = y1 * b * z2 % P, y2 * a * z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else INFINITY
    h, r = u2 - u1, s2 - s1
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    nx = (r * r - hhh - 2 * v) % P
    return nx, (r * (v - nx) - s1 * hhh) % P, h * z1 * z2 % P


def multiply(point: Affine, k: int):
    """k * point in Jacobian coordinates."""
    acc, q = INFINITY, (point[0], point[1], 1)
    for bit in bin(k)[2:]:
        acc = _double(acc)
        if bit == "1":
            acc = _add(acc, q)
    return acc


def point_from_bytes(data: bytes) -> Optional[Affine]:
    if len(data) != 66 or not 8 <= data[0] <= 11:
        return None
    u = int.from_bytes(bytes([data[0] & 1]) + data[1:], "big")
    if u >= P:
        return None
    c = (u * u * u - 3 * u + B) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return u, y if y & 1 == (data[0] >> 1) & 1 else P - y


def scalar_from_bytes(data: bytes) -> Optional[int]:
    if len(data) != 66 or data[0] not in (16, 20):
        return None
    s = int.from_bytes(bytes([data[0] >> 2 & 1]) + data[1:], "big")
    return s if s < N else None


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 131 or not 24 <= sig[0] <= 31:
        return False
    point = point_from_bytes(pubkey)
    r_bytes = bytes([sig[0] & 11]) + sig[1:66]
    r = point_from_bytes(r_bytes)
    s = scalar_from_bytes(bytes([sig[0] & 20]) + sig[66:])
    if point is None or r is None or s is None:
        return False
    e = int.from_bytes(tagged_hash("secp521r1-schnorr/challenge", r_bytes + pubkey + msg), "big")
    x, y, z = _add(multiply(G, s), multiply((point[0], P - point[1]), e))
    zz = z * z % P
    return z != 0 and (x - r[0] * zz) % P == 0 and (y - r[1] * zz * z) % P == 0
