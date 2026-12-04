"""Task C1 -- birthday collision on SHA-256 truncated to t bits.
usage: python birthday.py T (T = 24 .. 48; expect about 2^(T/2) hashes)"""
import hashlib
import math
import os
import sys
import time


def h(msg: bytes, t: int) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big") >> (256 - t)


def main() -> None:
    t = int(sys.argv[1]) if len(sys.argv) > 1 else 32
    if not (1 <= t <= 256):
        raise ValueError("t must be between 1 and 256")

    seen = {}  # truncated hash -> message
    start = time.perf_counter()
    count = 0

    while True:
        m = os.urandom(16)
        count += 1
        d = h(m, t)
        if d in seen and seen[d] != m:
            break
        seen[d] = m

    m1 = seen[d]
    el = time.perf_counter() - start
    rate = count / el if el > 0 else float("inf")
    print(
        f"t = {t} bits: collision after {count:,} hashes "
        f"(sqrt(pi/2 * 2^t) = {math.sqrt(math.pi / 2 * 2**t):,.0f})"
    )
    print(f"  m1 = {m1.hex()}\n  m2 = {m.hex()}")
    print(f"  SHA-256(m1) = {hashlib.sha256(m1).hexdigest()}")
    print(f"  SHA-256(m2) = {hashlib.sha256(m).hexdigest()}")
    print(f"  time {el:.2f} s; table {len(seen):,} entries")
    print(
        f"  extrapolated full SHA-256 (t=256): 2^128 hashes = "
        f"{2**128 / rate / 3.15e7:.1e} years at this rate"
    )


if __name__ == "__main__":
    main()
