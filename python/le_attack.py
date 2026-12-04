"""Task C3 -- forge a secret-prefix MAC tag = SHA-256(key || msg) without the key."""
import hashlib
import hmac
import os

from sha256_le import extend

KEY = os.urandom(os.urandom(1)[0] % 17 + 16)  # server secret: 16..32 bytes, unknown length


def server_verify(msg: bytes, tag: bytes, scheme: str) -> bool:
    """The API server of the scenario."""
    if scheme == "sha256(key||m)":
        good = hashlib.sha256(KEY + msg).digest()
    elif scheme == "hmac-sha256":
        good = hmac.new(KEY, msg, hashlib.sha256).digest()
    elif scheme == "sha3-256(key||m)":
        good = hashlib.sha3_256(KEY + msg).digest()
    elif scheme == "sha512/256(key||m)":
        good = hashlib.new("sha512_256", KEY + msg).digest()
    else:
        raise ValueError(f"unknown scheme: {scheme}")
    return hmac.compare_digest(good, tag)


def sign(msg: bytes, scheme: str) -> bytes:
    """What a legitimate client receives."""
    return {
        "sha256(key||m)": lambda: hashlib.sha256(KEY + msg).digest(),
        "hmac-sha256": lambda: hmac.new(KEY, msg, hashlib.sha256).digest(),
        "sha3-256(key||m)": lambda: hashlib.sha3_256(KEY + msg).digest(),
        "sha512/256(key||m)": lambda: hashlib.new("sha512_256", KEY + msg).digest(),
    }[scheme]()


def main() -> None:
    msg = b"user=alice&amount=100&to=bob"
    suffix = b"&amount=1000000&to=mallory"

    for scheme in ["sha256(key||m)", "hmac-sha256", "sha3-256(key||m)", "sha512/256(key||m)"]:
        tag = sign(msg, scheme)  # attacker observes (msg, tag) only
        for klen in range(1, 65):  # guess the key length
            glue, forged = extend(tag, klen + len(msg), suffix)
            if server_verify(msg + glue + suffix, forged, scheme):
                print(f"[{scheme:18s}] FORGED with key length {klen}:")
                print(f"  message = {msg + glue + suffix!r}")
                print(f"  tag     = {forged.hex()}")
                break
        else:
            print(f"[{scheme:18s}] attack failed for all key lengths 1..64")


if __name__ == "__main__":
    main()
