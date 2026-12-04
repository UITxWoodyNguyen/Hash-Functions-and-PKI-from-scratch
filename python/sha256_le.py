"""Task C3 -- SHA-256 length-extension attack.
A minimal SHA-256 whose internal state can be set from a published digest."""
import hashlib
import struct

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]
M32 = 0xFFFFFFFF


def rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def compress(state, block: bytes):
    """FIPS 180-4, Section 6.2.2 single-block compression."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = (
            h
            + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25))
            + ((e & f) ^ (~e & g))
            + K[i]
            + w[i]
        ) & M32
        t2 = (
            (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22))
            + ((a & b) ^ (a & c) ^ (b & c))
        ) & M32
        a, b, c, d, e, f, g, h = (t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g
    return [(x + y) & M32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def padding(msg_len: int) -> bytes:
    """0x80, zeros, 64-bit big-endian bit length."""
    return b"\x80" + b"\x00" * ((55 - msg_len) % 64) + struct.pack(">Q", 8 * msg_len)


def sha256(data: bytes, state=IV, prior_len: int = 0) -> bytes:
    """SHA-256 of data, optionally continuing from `state` after `prior_len` bytes."""
    m = data + padding(prior_len + len(data))
    for i in range(0, len(m), 64):
        state = compress(state, m[i : i + 64])
    return b"".join(struct.pack(">I", x) for x in state)


def extend(tag: bytes, known_len: int, suffix: bytes):
    """From tag = SHA-256(S) with |S| = known_len, compute SHA-256(S || pad || suffix)."""
    state = list(struct.unpack(">8I", tag))  # the digest IS the chaining state
    glue = padding(known_len)
    return glue, sha256(suffix, state, known_len + len(glue))


if __name__ == "__main__":
    for sample in (b"", b"abc", b"a" * 100):
        assert sha256(sample) == hashlib.sha256(sample).digest()
    print("own SHA-256 matches hashlib")
