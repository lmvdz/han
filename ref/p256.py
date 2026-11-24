"""P-256 (secp256r1) ECDSA with SHA-256 for passkey presence (DECISIONS-g2, P-18): pure Python, no dependencies.

`verify` is what Policy runs: strict DER (short lengths, minimal integers, nothing after), 1 <= r, s < n, low-S
(s <= (n-1)/2), a public key that is an uncompressed point on the curve. `sign` (RFC 6979 deterministic nonces, low-S)
and `public_key` exist for the vector generators and tests; nothing in Policy signs.
"""
from __future__ import annotations
import hashlib
import hmac

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
HALF_N = (N - 1) // 2


def on_curve(pt) -> bool:
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0: return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    out = None
    while k:
        if k & 1: out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def decode_point(raw: bytes):
    """An uncompressed SEC1 point (04 || x || y, 65 bytes) on the curve, or None."""
    if len(raw) != 65 or raw[0] != 4: return None
    pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big"))
    return pt if on_curve(pt) else None


def encode_point(pt) -> bytes:
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def parse_der(sig: bytes):
    """(r, s) of a strict DER ECDSA signature, or None: SEQUENCE of two positive INTEGERs, short-form lengths, minimal
    encodings (no leading 0x00 unless the next byte has its high bit set), nothing after."""
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2 or sig[1] >= 0x80: return None
    out, i = [], 2
    for _ in range(2):
        if i + 2 > len(sig) or sig[i] != 0x02: return None
        n = sig[i + 1]
        if n == 0 or n >= 0x80 or i + 2 + n > len(sig): return None
        v = sig[i + 2:i + 2 + n]
        if v[0] & 0x80: return None                                     # negative
        if n > 1 and v[0] == 0 and not v[1] & 0x80: return None         # not minimal
        out.append(int.from_bytes(v, "big"))
        i += 2 + n
    return tuple(out) if i == len(sig) else None


def encode_der(r: int, s: int) -> bytes:
    def integer(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80: b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = integer(r) + integer(s)
    return b"\x30" + bytes([len(body)]) + body


def verify(public_key: bytes, message: bytes, sig: bytes) -> str | None:
    """None if `sig` is a valid strict-DER, low-S ECDSA P-256/SHA-256 signature of `message` by `public_key`; else why not."""
    q = decode_point(public_key)
    if q is None: return "public key is not a P-256 point"
    rs = parse_der(sig)
    if rs is None: return "signature is not strict DER"
    r, s = rs
    if not (1 <= r < N and 1 <= s < N): return "signature out of range"
    if s > HALF_N: return "signature is not low-S"
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    if pt is None or pt[0] % N != r: return "signature does not verify"
    return None


def public_key(secret: int) -> bytes:
    return encode_point(_mul(secret, G))


def sign(secret: int, message: bytes) -> bytes:
    """Deterministic (RFC 6979, HMAC-SHA-256) low-S ECDSA P-256/SHA-256 in strict DER. For generators and tests."""
    h = hashlib.sha256(message).digest()
    x, e = secret.to_bytes(32, "big"), int.from_bytes(h, "big")
    h1 = (e % N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        t = int.from_bytes(v, "big")
        if 1 <= t < N:
            r = _mul(t, G)[0] % N
            s = pow(t, -1, N) * (e + r * secret) % N
            if r and s:
                return encode_der(r, s if s <= HALF_N else N - s)
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()


def high_s(sig: bytes) -> bytes:
    """The same signature with s replaced by n - s: still valid ECDSA, but not low-S (for negative vectors)."""
    r, s = parse_der(sig)
    return encode_der(r, N - s)
