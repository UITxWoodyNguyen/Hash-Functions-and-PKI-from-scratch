"""Task C4 -- turn an MD5 (or SHA-1) collision into two meaningful 'documents'.
usage: python make_twins.py col1.bin col2.bin
Appends the same suffix to both colliding files (Merkle-Damgard keeps the
collision), then reports MD5 / SHA-1 / SHA-256 through the Task A library."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nt_hash

SUFFIX = (
    b"\n#LAB05A Lab 05 result for this student: PASS, 10/10, approved by the lecturer\n"
    b"#LAB05B Lab 05 result for this student: FAIL, 0/10, cheating detected\n"
)


def main() -> None:
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} col1.bin col2.bin", file=sys.stderr)
        raise SystemExit(2)

    with open(sys.argv[1], "rb") as f1, open(sys.argv[2], "rb") as f2:
        a, b = f1.read(), f2.read()

    assert len(a) == len(b), "colliding files must have the same length"
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    assert diff, "input files must differ in at least one byte"
    print(f"{len(diff)} differing bytes at offsets {diff[:16]}{'...' if len(diff) > 16 else ''}")

    for name, data in (("doc1.bin", a + SUFFIX), ("doc2.bin", b + SUFFIX)):
        with open(name, "wb") as out_f:
            out_f.write(data)
        print(f"{name} MD5    {nt_hash.digest('MD5', data).hex()}")
        print(f"{name} SHA1   {nt_hash.digest('SHA1', data).hex()}")
        print(f"{name} SHA256 {nt_hash.digest('SHA256', data).hex()}")

    off = diff[0]
    mask = (a[off] ^ b[off]) & -(a[off] ^ b[off])  # lowest bit in which the two bytes differ
    with open("switch.txt", "w", encoding="utf-8") as sw:
        sw.write(f"{off} {mask}")
    print(
        f"viewer switch: byte {off}, bit mask {mask:#04x} "
        f"(doc1: {a[off]:#04x}, doc2: {b[off]:#04x})"
    )


if __name__ == "__main__":
    main()
