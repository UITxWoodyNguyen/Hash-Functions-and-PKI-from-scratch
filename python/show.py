"""Task C4 -- a 'document viewer' whose output depends on one bit of the collision block.
usage: python show.py doc1.bin (reads the byte offset and bit from switch.txt)"""
import sys


def main() -> None:
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <doc.bin>", file=sys.stderr)
        raise SystemExit(2)

    with open(sys.argv[1], "rb") as f:
        data = f.read()
    with open("switch.txt", "r", encoding="utf-8") as sw:
        off, mask = map(int, sw.read().split())

    lines = {
        line[:7]: line[8:]
        for line in data.split(b"\n")
        if line.startswith((b"#LAB05A", b"#LAB05B"))
    }
    print((lines[b"#LAB05A"] if data[off] & mask else lines[b"#LAB05B"]).decode())


if __name__ == "__main__":
    main()
