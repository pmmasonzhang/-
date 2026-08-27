"""Small educational SM2 signature implementation.

This module prioritizes readability and protocol inspection. It is NOT a
constant-time, production, interoperability-certified, or compliance-certified
implementation.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]

P = int("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16)
A = int("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", 16)
B = int("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16)
N = int("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", 16)
GX = int("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", 16)
GY = int("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", 16)
G: Point = (GX, GY)
DEFAULT_USER_ID = b"1234567812345678"


def _inv(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def is_on_curve(point: Point) -> bool:
    if point is None:
        return True
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(left: Point, right: Point) -> Point:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if left == right:
        if y1 == 0:
            return None
        slope = ((3 * x1 * x1 + A) * _inv(2 * y1, P)) % P
    else:
        slope = ((y2 - y1) * _inv(x2 - x1, P)) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    result = (x3, y3)
    if not is_on_curve(result):
        raise ArithmeticError("elliptic-curve arithmetic produced an invalid point")
    return result


def scalar_mult(scalar: int, point: Point = G) -> Point:
    if point is None or scalar % N == 0:
        return None
    if scalar < 0:
        x, y = point
        return scalar_mult(-scalar, (x, (-y) % P))
    if not is_on_curve(point):
        raise ValueError("point is not on the SM2 curve")
    result: Point = None
    addend = point
    k = scalar
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def _i2b(value: int) -> bytes:
    return value.to_bytes(32, "big")


def sm3(data: bytes) -> bytes:
    h = hashlib.new("sm3")
    h.update(data)
    return h.digest()


def public_from_private(private_key: int) -> Tuple[int, int]:
    if not 1 <= private_key < N:
        raise ValueError("private key must be in [1, n-1]")
    public_key = scalar_mult(private_key, G)
    if public_key is None:
        raise ValueError("invalid private key")
    return public_key


def generate_private_key() -> int:
    return secrets.randbelow(N - 1) + 1


def compute_za(user_id: bytes, public_key: Tuple[int, int]) -> bytes:
    if len(user_id) * 8 > 0xFFFF:
        raise ValueError("user ID is too long for SM2 ENTL encoding")
    if not is_on_curve(public_key) or public_key is None:
        raise ValueError("public key is not a valid SM2 curve point")
    entl = (len(user_id) * 8).to_bytes(2, "big")
    x, y = public_key
    payload = entl + user_id + _i2b(A) + _i2b(B) + _i2b(GX) + _i2b(GY) + _i2b(x) + _i2b(y)
    return sm3(payload)


def _message_digest(message: bytes, public_key: Tuple[int, int], user_id: bytes) -> int:
    return int.from_bytes(sm3(compute_za(user_id, public_key) + message), "big")


def sign(message: bytes, private_key: int, *, user_id: bytes = DEFAULT_USER_ID, k: Optional[int] = None) -> Tuple[int, int]:
    public_key = public_from_private(private_key)
    e = _message_digest(message, public_key, user_id)
    denominator_inv = _inv(1 + private_key, N)
    if k is not None and not 1 <= k < N:
        raise ValueError("nonce k must be in [1, n-1]")
    while True:
        nonce = k if k is not None else secrets.randbelow(N - 1) + 1
        point = scalar_mult(nonce, G)
        if point is None:
            if k is not None:
                raise ValueError("fixed nonce produced point at infinity")
            continue
        x1, _ = point
        r = (e + x1) % N
        if r == 0 or (r + nonce) % N == 0:
            if k is not None:
                raise ValueError("fixed nonce produced an invalid SM2 r value")
            continue
        s = (denominator_inv * (nonce - r * private_key)) % N
        if s == 0:
            if k is not None:
                raise ValueError("fixed nonce produced an invalid SM2 s value")
            continue
        return r, s


def verify(message: bytes, signature: Tuple[int, int], public_key: Tuple[int, int], *, user_id: bytes = DEFAULT_USER_ID) -> bool:
    if not is_on_curve(public_key) or public_key is None:
        return False
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False
    t = (r + s) % N
    if t == 0:
        return False
    e = _message_digest(message, public_key, user_id)
    point = point_add(scalar_mult(s, G), scalar_mult(t, public_key))
    if point is None:
        return False
    x1, _ = point
    return (e + x1) % N == r
