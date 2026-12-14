"""
SHA-256, HMAC-SHA256 and PBKDF2-HMAC-SHA256 implemented from scratch.

References:
  - SHA-256: NIST FIPS 180-4, section 6.2
  - HMAC:    RFC 2104
  - PBKDF2:  RFC 8018 (PKCS #5 v2.1), section 5.2

No hashlib / hmac library is used here. The test suite checks every function
against the official test vectors and against Python's hashlib.
"""

from __future__ import annotations

import struct

_MASK = 0xFFFFFFFF

# First 32 bits of the fractional parts of the cube roots of the first 64 primes
_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)

# First 32 bits of the fractional parts of the square roots of the first 8 primes
_H0 = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)

BLOCK_SIZE = 64   # bytes (512 bits)
DIGEST_SIZE = 32  # bytes (256 bits)


_unpack16 = struct.Struct(">16I").unpack
_pack8 = struct.Struct(">8I").pack


def _compress(state: tuple, block: bytes, _K=_K, M=_MASK) -> tuple:
    """Process one 64-byte block (FIPS 180-4, 6.2.2)."""
    # 1. Message schedule: expand 16 words to 64
    w = list(_unpack16(block))
    for t in range(16, 64):
        x = w[t - 15]
        y = w[t - 2]
        s0 = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3)
        s1 = ((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10)
        w.append((w[t - 16] + w[t - 7] + (s0 & M) + (s1 & M)) & M)

    # 2. 64 rounds
    a, b, c, d, e, f, g, h = state
    for k, wt in zip(_K, w):
        S1 = (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) & M
        t1 = h + S1 + ((e & f) ^ (~e & g)) + k + wt
        t2 = ((((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) & M) \
            + ((a & b) ^ (a & c) ^ (b & c))
        h = g
        g = f
        f = e
        e = (d + t1) & M
        d = c
        c = b
        b = a
        a = (t1 + t2) & M

    # 3. Add the compressed chunk to the current hash value
    s = state
    return ((s[0] + a) & M, (s[1] + b) & M, (s[2] + c) & M, (s[3] + d) & M,
            (s[4] + e) & M, (s[5] + f) & M, (s[6] + g) & M, (s[7] + h) & M)


class SHA256:
    """Streaming SHA-256, same interface as hashlib: update(), digest(), hexdigest(), copy()."""

    digest_size = DIGEST_SIZE
    block_size = BLOCK_SIZE

    def __init__(self, data: bytes = b""):
        self._h = _H0
        self._buf = b""
        self._len = 0  # total message length in bytes
        if data:
            self.update(data)

    def update(self, data: bytes) -> "SHA256":
        data = bytes(data)
        self._len += len(data)
        buf = self._buf + data
        n = len(buf) - len(buf) % BLOCK_SIZE
        h = self._h
        for i in range(0, n, BLOCK_SIZE):
            h = _compress(h, buf[i:i + BLOCK_SIZE])
        self._h = h
        self._buf = buf[n:]
        return self

    def copy(self) -> "SHA256":
        c = SHA256.__new__(SHA256)
        c._h, c._buf, c._len = self._h, self._buf, self._len
        return c

    def digest(self) -> bytes:
        # Padding (FIPS 180-4, 5.1.1): 0x80, zeros, then 64-bit big-endian bit length
        pad_len = (55 - self._len) % BLOCK_SIZE
        tail = self._buf + b"\x80" + b"\x00" * pad_len + struct.pack(">Q", self._len * 8)
        h = self._h
        for i in range(0, len(tail), BLOCK_SIZE):
            h = _compress(h, tail[i:i + BLOCK_SIZE])
        return struct.pack(">8I", *h)

    def hexdigest(self) -> str:
        return self.digest().hex()


def sha256(data: bytes = b"") -> SHA256:
    return SHA256(data)


# --------------------------------------------------------------------------- #
# HMAC (RFC 2104)
# --------------------------------------------------------------------------- #
class HMAC_SHA256:
    def __init__(self, key: bytes, msg: bytes = b""):
        key = bytes(key)
        if len(key) > BLOCK_SIZE:
            key = SHA256(key).digest()
        key = key.ljust(BLOCK_SIZE, b"\x00")
        self._inner = SHA256(bytes(b ^ 0x36 for b in key))
        self._outer = SHA256(bytes(b ^ 0x5C for b in key))
        if msg:
            self.update(msg)

    def update(self, msg: bytes) -> "HMAC_SHA256":
        self._inner.update(msg)
        return self

    def copy(self) -> "HMAC_SHA256":
        c = HMAC_SHA256.__new__(HMAC_SHA256)
        c._inner, c._outer = self._inner.copy(), self._outer.copy()
        return c

    def digest(self) -> bytes:
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return HMAC_SHA256(key, msg).digest()


# --------------------------------------------------------------------------- #
# PBKDF2-HMAC-SHA256 (RFC 8018, 5.2)
# --------------------------------------------------------------------------- #
def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if dklen < 1:
        raise ValueError("dklen must be >= 1")
    prf = HMAC_SHA256(password)  # key setup done once; copied for every block
    # Speed-up (same maths): after the 64-byte key block, every later HMAC input
    # in the loop is a 32-byte digest, so each hash is exactly one pre-padded
    # block (32 bytes data + 0x80 + zeros + bit length 96*8 = 768).
    istate, ostate = prf._inner._h, prf._outer._h
    pad = b"\x80" + b"\x00" * 23 + struct.pack(">Q", (BLOCK_SIZE + DIGEST_SIZE) * 8)
    compress, pack8 = _compress, _pack8
    out = b""
    block_index = 1
    while len(out) < dklen:
        u = prf.copy().update(salt + struct.pack(">I", block_index)).digest()
        acc = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = pack8(*compress(ostate, pack8(*compress(istate, u + pad)) + pad))
            acc ^= int.from_bytes(u, "big")
        out += acc.to_bytes(DIGEST_SIZE, "big")
        block_index += 1
    return out[:dklen]
